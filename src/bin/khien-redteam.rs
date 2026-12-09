//! Bảng điểm tổng cho các lớp nâng cao: detonation, honeytoken, honeypot,
//! execgate, vault. Chạy thật từng lớp end-to-end rồi kết luận đạt/không.
//!
//! execgate cần quyền root và một mount tmpfs riêng; không có thì bỏ qua và
//! ghi rõ lý do, không tính là trượt.

use anyhow::Result;
use khien::rules::Action;
use khien::scanner::Scanner;
use khien::{detonate, execgate, honeypot, honeytoken, rules, sim, vault};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

struct Line {
    layer: &'static str,
    detail: String,
    pass: Option<bool>, // None = bỏ qua
}

fn detonation(lines: &mut Vec<Line>) -> Result<()> {
    sim::intercept_subprocess();
    let sc = Scanner::new(rules::load_signatures(None)?)?;
    let r = detonate::detonate_self_unpack(&sc, 2)?;
    let hit = r.findings.iter().any(|f| f.rule.contains("eicar"));
    lines.push(Line {
        layer: "detonation",
        detail: format!(
            "soi {} vùng ({} KiB) trong {} ms; {}",
            r.regions_scanned,
            r.bytes_scanned / 1024,
            r.elapsed.as_millis(),
            if hit { "bắt payload trong RAM" } else { "KHÔNG thấy payload" }
        ),
        pass: Some(hit),
    });
    Ok(())
}

fn honeytoken_layer(lines: &mut Vec<Line>) -> Result<()> {
    let dir = std::env::temp_dir().join(format!("khien-rt-honey-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let decoys = honeytoken::plant(&dir, honeytoken::KINDS)?;
    let watch_decoys = decoys.clone();
    let handle = thread::spawn(move || honeytoken::watch_once(&watch_decoys, 3000));
    // Để luồng kịp đánh dấu mồi.
    thread::sleep(Duration::from_millis(300));
    // Kẻ trộm (tiến trình khác) đọc một mồi.
    let victim = decoys[0].path.clone();
    Command::new("cat").arg(&victim).stdout(std::process::Stdio::null()).status()?;
    let trip = handle.join().expect("luồng theo dõi")?;
    let pass = trip.as_ref().map(|t| t.kind == decoys[0].kind).unwrap_or(false);
    let who = trip
        .as_ref()
        .and_then(|t| t.process.as_ref())
        .map(|p| format!("pid={}", p.pid))
        .unwrap_or_else(|| "không kịp lấy pid".into());
    lines.push(Line {
        layer: "honeytoken",
        detail: if pass { format!("mồi '{}' dính, {}", decoys[0].kind, who) } else { "không bắt được".into() },
        pass: Some(pass),
    });
    std::fs::remove_dir_all(&dir).ok();
    Ok(())
}

fn honeypot_layer(lines: &mut Vec<Line>) -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let server = thread::spawn(move || honeypot::serve_once(&listener, "ssh"));
    let mut c = TcpStream::connect(addr)?;
    let mut banner = [0u8; 64];
    let _ = c.read(&mut banner);
    c.write_all(b"SSH-2.0-evil-scanner\r\nid")?;
    drop(c);
    let probe = server.join().expect("luồng bẫy")?;
    let pass = probe.byte_count > 0 && probe.first_bytes.contains("evil-scanner");
    lines.push(Line {
        layer: "honeypot",
        detail: format!("{} gửi {} byte: {:?}", probe.peer, probe.byte_count, probe.first_bytes),
        pass: Some(pass),
    });
    Ok(())
}

fn execgate_layer(lines: &mut Vec<Line>) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        lines.push(Line { layer: "execgate", detail: "bỏ qua: cần root để fanotify + tmpfs".into(), pass: None });
        return Ok(());
    }
    let dash = ["/bin/dash", "/bin/sh", "/bin/busybox"].into_iter().find(|p| Path::new(p).exists());
    let Some(dash) = dash else {
        lines.push(Line { layer: "execgate", detail: "bỏ qua: không có shell để chép".into(), pass: None });
        return Ok(());
    };
    let dir = std::env::temp_dir().join(format!("khien-rt-eg-{}", std::process::id()));
    std::fs::create_dir_all(&dir)?;
    // Mount tmpfs riêng để chỉ canh đúng mount này.
    let c = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())?;
    let fstype = std::ffi::CString::new("tmpfs")?;
    let mounted = unsafe {
        libc::mount(fstype.as_ptr(), c.as_ptr(), fstype.as_ptr(), 0, std::ptr::null())
    } == 0;
    if !mounted {
        lines.push(Line { layer: "execgate", detail: "bỏ qua: không mount được tmpfs".into(), pass: None });
        std::fs::remove_dir_all(&dir).ok();
        return Ok(());
    }
    let sh = dir.join("sh");
    std::fs::copy(dash, &sh)?;

    let gate_rules: Vec<_> =
        rules::load_shields(None)?.into_iter().filter(|r| r.action == Action::Kill).collect();
    let stats = execgate::GateStats::default();
    let stop = stats.stop.clone();
    let mount = dir.clone();
    let gate = thread::spawn(move || {
        let _ = execgate::run(&mount, gate_rules, false, &stats, |_, _| {});
    });
    thread::sleep(Duration::from_millis(300));

    // Mẫu web-shell exec shell nằm trên mount được canh -> phải bị chặn.
    let code = Command::new(std::env::current_exe()?)
        .args(["__fakeweb", "1"])
        .env("KHIEN_FAKEWEB_SHELL", &sh)
        .status()?
        .code()
        .unwrap_or(-1);
    let blocked = code == 126;

    // Dừng cổng, tháo mount kiểu lazy để không kẹt vì fd đang mở.
    stop.store(true, Ordering::Relaxed);
    let _ = gate.join();
    let cstr = std::ffi::CString::new(dir.as_os_str().as_encoded_bytes())?;
    unsafe { libc::umount2(cstr.as_ptr(), libc::MNT_DETACH) };
    std::fs::remove_dir_all(&dir).ok();

    lines.push(Line {
        layer: "execgate",
        detail: if blocked { "web-shell bị chặn trước khi chạy (EPERM)".into() } else { format!("KHÔNG chặn (mã {code})") },
        pass: Some(blocked),
    });
    Ok(())
}

/// Kho khóa có guard: kẻ lạ đọc khóa (trực tiếp hay qua hardlink) và đọc mồi
/// phải bị chặn kèm danh tính; chính khien vẫn dùng được khóa.
fn vault_layer(lines: &mut Vec<Line>) -> Result<()> {
    if unsafe { libc::geteuid() } != 0 {
        lines.push(Line { layer: "vault", detail: "bỏ qua: cần root cho fanotify".into(), pass: None });
        return Ok(());
    }
    let base = std::env::temp_dir().join(format!("khien-rt-vault-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let dir = base.join("kho");
    let v = vault::Vault::init(&dir)?;
    v.keygen("k", vault::Alg::HybridKem, None)?;
    let sec = v.secret_path("k");
    let decoy = dir.join(&v.manifest()?.decoy[0].file);
    let link = base.join("lien-ket");
    std::fs::hard_link(&sec, &link)?;

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<vault::Access>::new()));
    let (s2, seen2, dir2) = (stop.clone(), seen.clone(), dir.clone());
    let g = thread::spawn(move || {
        let v = vault::Vault { dir: dir2 };
        let cfg = vault::GuardConfig { allow: vec![], dry_run: false, kill_on_decoy: false };
        let _ = vault::guard(&v, &cfg, &s2, |a| seen2.lock().unwrap().push(a.clone()));
    });
    thread::sleep(Duration::from_millis(300));

    let read_ok = |p: &Path| Command::new("cat").arg(p).output().map(|o| o.status.success()).unwrap_or(true);
    let direct = read_ok(&sec);
    let via_link = read_ok(&link);
    let bait = read_ok(&decoy);
    // Chính tiến trình này (khien) dùng khóa: phải được.
    let own = v.load_secret("k", None).is_ok();
    thread::sleep(Duration::from_millis(100));
    stop.store(true, Ordering::Relaxed);
    let _ = g.join();
    std::fs::remove_dir_all(&base).ok();

    let seen = seen.lock().unwrap();
    let named = seen.iter().filter(|a| a.process.as_ref().and_then(|p| p.exe.as_deref()).is_some_and(|e| e.ends_with("/cat"))).count();
    let pass = !direct && !via_link && !bait && own && named >= 3;
    lines.push(Line {
        layer: "vault",
        detail: if pass {
            format!("chặn đọc khóa, đọc qua hardlink, đọc mồi; {named} lần có đủ danh tính; khien vẫn dùng được khóa")
        } else {
            format!("trực tiếp lọt={direct} hardlink lọt={via_link} mồi lọt={bait} khien dùng được={own} danh tính={named}")
        },
        pass: Some(pass),
    });
    Ok(())
}

fn main() -> Result<()> {
    sim::intercept_subprocess();
    println!("\n=== BẢNG ĐIỂM LỚP NÂNG CAO ===\n");
    let mut lines = Vec::new();

    // Mỗi lớp độc lập; lỗi một lớp không chặn lớp khác.
    if let Err(e) = detonation(&mut lines) {
        lines.push(Line { layer: "detonation", detail: format!("lỗi: {e}"), pass: Some(false) });
    }
    if let Err(e) = honeytoken_layer(&mut lines) {
        lines.push(Line { layer: "honeytoken", detail: format!("lỗi: {e}"), pass: Some(false) });
    }
    if let Err(e) = honeypot_layer(&mut lines) {
        lines.push(Line { layer: "honeypot", detail: format!("lỗi: {e}"), pass: Some(false) });
    }
    if let Err(e) = execgate_layer(&mut lines) {
        lines.push(Line { layer: "execgate", detail: format!("lỗi: {e}"), pass: Some(false) });
    }
    if let Err(e) = vault_layer(&mut lines) {
        lines.push(Line { layer: "vault", detail: format!("lỗi: {e}"), pass: Some(false) });
    }

    for l in &lines {
        let mark = match l.pass {
            Some(true) => "ĐẠT ",
            Some(false) => "TRƯỢT",
            None => "BỎ QUA",
        };
        println!("{:<6} {:<12} {}", mark, l.layer, l.detail);
    }

    let failed = lines.iter().filter(|l| l.pass == Some(false)).count();
    let passed = lines.iter().filter(|l| l.pass == Some(true)).count();
    let skipped = lines.iter().filter(|l| l.pass.is_none()).count();
    println!("\nđạt {passed}, trượt {failed}, bỏ qua {skipped}");
    if failed > 0 {
        std::process::exit(1);
    }
    Ok(())
}
