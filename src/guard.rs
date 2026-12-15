//! Tiến trình giám sát: chạy mọi lớp khien được bật trong cấu hình, mỗi lớp
//! một luồng, và tự khởi động lại lớp nào gặp lỗi.
//!
//! Về độ bền: bền ở cấp tiến trình (bị kill, máy khởi động lại) là việc của
//! systemd với Restart=always; xem khien.service. Không hứa "bất tử" — hứa tự
//! phục hồi, và hứa *để lại dấu*: bị dừng thì ghi lại ai dừng, bị kill -9 thì
//! lần chạy sau báo rằng lần trước kết thúc bất thường.

use crate::config::Config;
use crate::rules::ShieldRule;
use crate::shield::Shield;
use crate::journal::now as unix_s;
use crate::{baseline, execgate, patrol, secretguard, sshguard, tripwire};
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Chạy một worker, tự khởi động lại nếu nó trả lỗi, cho tới khi `stop`.
fn supervise<F>(name: &str, stop: &Arc<AtomicBool>, worker: F)
where
    F: Fn(&Arc<AtomicBool>) -> anyhow::Result<()>,
{
    let mut backoff = 1u64;
    while !stop.load(Ordering::Relaxed) {
        match worker(stop) {
            Ok(()) => break, // worker chủ động kết thúc
            Err(e) => {
                eprintln!("[guard] lớp '{name}' lỗi: {e}; thử lại sau {backoff}s");
                for _ in 0..backoff {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

/// Ghi sự kiện vào sổ trực (kèm chuông báo) rồi in. Chế độ JSON thêm tên lớp
/// để bên đọc phân loại được.
fn emit<T: Serialize>(json: bool, layer: &str, ev: &T, text: impl FnOnce(&T)) {
    let v = serde_json::to_value(ev).unwrap_or_default();
    crate::journal::record(layer, &v);
    if json {
        println!("{}", serde_json::json!({ "layer": layer, "event": v }));
    } else {
        text(ev);
    }
}

#[derive(Serialize)]
struct SelfEvent {
    what: String,
}

fn self_event(json: bool, what: String) {
    emit(json, "khien", &SelfEvent { what }, |e| println!("[KHIEN] {}", e.what));
}

/// Đọc trạng thái lần chạy trước rồi ghi "đang chạy". Nếu lần trước không
/// ghi được "đã dừng" thì nó bị kill -9, bị treo, hoặc máy sập.
fn mark_running(state_dir: &Path, json: bool) {
    use std::os::unix::fs::DirBuilderExt;
    let _ = fs::DirBuilder::new().recursive(true).mode(0o700).create(state_dir);
    let f = state_dir.join("state");
    if let Ok(prev) = fs::read_to_string(&f) {
        if prev.starts_with("running") {
            self_event(json, format!("lần chạy trước kết thúc bất thường ({}): bị kill -9, treo, hoặc máy sập", prev.trim()));
        }
    }
    if let Err(e) = fs::write(&f, format!("running pid={} since={}\n", std::process::id(), unix_s())) {
        eprintln!("[guard] không ghi được {}: {e}", f.display());
    }
}

fn mark_stopped(state_dir: &Path, sender: i32) {
    let _ = fs::write(state_dir.join("state"), format!("stopped at={} by_pid={sender}\n", unix_s()));
}

fn describe_pid(pid: i32) -> String {
    match crate::proc::read(pid) {
        Some(p) => {
            let cmd: String = p.cmdline.chars().take(200).collect();
            format!("pid={pid} exe={} cmd={cmd:?}", p.exe.as_deref().unwrap_or("?"))
        }
        None if pid == 0 => "kernel".into(),
        None => format!("pid={pid} (đã thoát)"),
    }
}

type Worker = Box<dyn Fn(&Arc<AtomicBool>) -> anyhow::Result<()> + Send>;

/// Dựng tường thành theo cấu hình. Không trả về.
pub fn run(cfg: Config, rules: Vec<ShieldRule>) -> ! {
    let stop = Arc::new(AtomicBool::new(false));
    let json = cfg.json;
    install_signal_handler(stop.clone(), json);
    let dry = cfg.dry_run;
    crate::journal::init(&cfg.state_dir, cfg.notify.clone());
    mark_running(&cfg.state_dir, json);

    let mut layers: Vec<String> = Vec::new();
    let mut handles = Vec::new();
    let mut spawn = |name: String, f: Worker| {
        let s = stop.clone();
        layers.push(name.clone());
        handles.push(thread::spawn(move || supervise(&name, &s, f)));
    };

    if cfg.shield.enabled {
        let (rules, interval) = (rules.clone(), Duration::from_millis(cfg.shield.interval_ms));
        spawn(
            "shield".into(),
            Box::new(move |stop| {
                let mut shield = Shield::new(rules.clone(), dry);
                shield.baseline();
                while !stop.load(Ordering::Relaxed) {
                    for e in shield.poll() {
                        emit(json, "shield", &e, |e| crate::shield::print_event(e, false));
                    }
                    thread::sleep(interval);
                }
                Ok(())
            }),
        );
    }

    for m in &cfg.execgate.mounts {
        let mount = execgate::mount_of(m);
        let rules = rules.clone();
        spawn(
            format!("execgate {}", mount.display()),
            Box::new(move |stop| {
                let stats = execgate::GateStats { stop: stop.clone(), ..Default::default() };
                execgate::run(&mount, rules.clone(), dry, &stats, |p, rule| {
                    if let Some(r) = rule {
                        let verdict = if r.action == crate::rules::Action::Kill && !dry { "CHẶN" } else { "BÁO" };
                        let ev = serde_json::json!({"verdict": verdict, "rule": r.name, "process": p});
                        emit(json, "execgate", &ev, |_| execgate::print_decision(p, r, dry, false));
                    }
                })
            }),
        );
    }

    if cfg.tripwire.enabled {
        let paths = cfg.tripwire_paths();
        if tripwire::any_present(&paths) {
            spawn(
                "tripwire".into(),
                Box::new(move |stop| {
                    tripwire::watch(&paths, stop, |c| emit(json, "tripwire", &c, |c| tripwire::print_change(c, false)))
                }),
            );
        }
    }

    let spec = cfg.secret_spec();
    if !spec.groups.is_empty() || !spec.decoys.is_empty() {
        spawn(
            "secrets".into(),
            Box::new(move |stop| {
                secretguard::guard(&spec, stop, |a| emit(json, "secrets", a, |a| secretguard::print_access(a, false)))
            }),
        );
    }

    if let Some(b) = cfg.baseline.clone() {
        spawn(
            "baseline".into(),
            Box::new(move |stop| {
                let model = baseline::Model::load(&b.model)?;
                let mount = execgate::mount_of(&b.mount);
                baseline::watch(&mount, &model, b.max_children, b.strict, &b.only, None, stop, |a| {
                    emit(json, "baseline", &a, |a| baseline::print_anomaly(a, false))
                })
            }),
        );
    }

    if cfg.patrol.enabled {
        let (dir, every) = (cfg.state_dir.clone(), cfg.patrol.interval_s);
        spawn(
            "patrol".into(),
            Box::new(move |stop| loop {
                match patrol::check(&dir, true)? {
                    None => self_event(json, "tuần tra: đã lập mốc, lần sau báo chỗ đổi".into()),
                    Some(changes) => changes.iter().for_each(|c| emit(json, "patrol", c, patrol::print_change)),
                }
                for _ in 0..every {
                    if stop.load(Ordering::Relaxed) {
                        return Ok(());
                    }
                    thread::sleep(Duration::from_secs(1));
                }
            }),
        );
    }

    if let Some(g) = cfg.sshguard.clone() {
        spawn(
            "sshguard".into(),
            Box::new(move |stop| sshguard::run(&g, dry, stop, |k| emit(json, "sshguard", &k, sshguard::print_knock))),
        );
    }

    eprintln!(
        "khien guard: {} luật hành vi; lớp: {}{}",
        rules.len(),
        layers.join(", "),
        if dry { " (chế độ thử: chỉ báo)" } else { "" }
    );
    self_event(json, format!("bắt đầu canh: {}", layers.join(", ")));

    for h in handles {
        let _ = h.join();
    }
    mark_stopped(&cfg.state_dir, STOP_SENDER.load(Ordering::SeqCst));
    std::process::exit(0);
}

// Xử lý tín hiệu bằng cách đặt cờ; chỉ dùng thao tác async-signal-safe.
// SA_SIGINFO cho biết pid đã gửi tín hiệu: dừng khien là để lại dấu.
static STOP_FLAG: AtomicBool = AtomicBool::new(false);
static STOP_SENDER: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_signal(_sig: libc::c_int, info: *mut libc::siginfo_t, _ctx: *mut libc::c_void) {
    if !info.is_null() {
        STOP_SENDER.store(unsafe { (*info).si_pid() }, Ordering::SeqCst);
    }
    STOP_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handler(stop: Arc<AtomicBool>, json: bool) {
    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = on_signal as extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
    // Cầu nối từ cờ tĩnh sang cờ dùng chung. Ghi ngay ai gửi tín hiệu, lúc
    // tiến trình đó có lẽ vẫn còn để đọc /proc.
    thread::spawn(move || loop {
        if STOP_FLAG.load(Ordering::SeqCst) {
            let sender = STOP_SENDER.load(Ordering::SeqCst);
            self_event(json, format!("bị yêu cầu dừng bởi {}", describe_pid(sender)));
            stop.store(true, Ordering::SeqCst);
            break;
        }
        thread::sleep(Duration::from_millis(200));
    });
}
