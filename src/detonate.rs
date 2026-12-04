//! Detonation: ép mẫu tự lộ. Cho nó chạy trong hộp cát cắt mạng, cô lập mount,
//! giới hạn tài nguyên, rồi soi bộ nhớ của nó bằng chính bộ luật quét file.
//!
//! Dùng để bắt mẫu "sạch trên đĩa" — bị nén/mã hóa nên quét file không thấy —
//! nhưng khi chạy phải tự giải nén ra RAM. Ta không điều khiển nó, chỉ bắt nó
//! khai. Cắt mạng (CLONE_NEWNET) bảo đảm nó không gửi được gì ra ngoài trong
//! lúc bị cho chạy.

use crate::scanner::{Finding, Scanner};
use anyhow::{bail, Context, Result};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Command;
use std::time::{Duration, Instant};

/// Giới hạn khi soi bộ nhớ, tránh đọc quá nhiều.
const MAX_REGION: u64 = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 256 * 1024 * 1024;

#[derive(Debug)]
pub struct Report {
    pub pid: i32,
    pub regions_scanned: usize,
    pub bytes_scanned: u64,
    pub findings: Vec<Finding>,
    pub elapsed: Duration,
}

/// Đặt rào an toàn trong tiến trình con, ngay trước execve.
///
/// # Safety
/// Chạy sau fork, trước exec: chỉ gọi hàm async-signal-safe. Ở đây toàn là
/// syscall trực tiếp, không cấp phát bộ nhớ.
unsafe fn sandbox_child() -> std::io::Result<()> {
    // Cắt mạng và cô lập mount: không exfil, không đụng mount thật.
    if libc::unshare(libc::CLONE_NEWNET | libc::CLONE_NEWNS) != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let lim = |res, soft, hard| {
        let rl = libc::rlimit { rlim_cur: soft, rlim_max: hard };
        libc::setrlimit(res, &rl);
    };
    lim(libc::RLIMIT_CPU, 5, 5); // tối đa 5 giây CPU
    lim(libc::RLIMIT_FSIZE, 1 << 20, 1 << 20); // ghi tối đa 1 MiB
    lim(libc::RLIMIT_NPROC, 32, 32); // chặn fork bomb
    lim(libc::RLIMIT_CORE, 0, 0); // không core dump
    Ok(())
}

fn read_region(mem: &mut std::fs::File, start: u64, end: u64) -> Option<Vec<u8>> {
    let len = end.saturating_sub(start).min(MAX_REGION);
    if len == 0 {
        return None;
    }
    mem.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = vec![0u8; len as usize];
    // Vùng nhớ có thể vừa bị thu hồi; đọc lỗi thì bỏ qua vùng đó.
    mem.read_exact(&mut buf).ok()?;
    Some(buf)
}

/// Soi bộ nhớ ghi được, ẩn danh của một pid; quét bằng Scanner.
fn scan_memory(scanner: &Scanner, pid: i32) -> Result<(usize, u64, Vec<Finding>)> {
    let maps = std::fs::read_to_string(format!("/proc/{pid}/maps")).context("đọc maps")?;
    let mut mem = std::fs::File::open(format!("/proc/{pid}/mem")).context("mở mem")?;
    let mut regions = 0;
    let mut total = 0u64;
    let mut findings = Vec::new();
    for line in maps.lines() {
        // dạng: start-end perms offset dev inode [path]
        let mut it = line.split_whitespace();
        let (Some(range), Some(perms)) = (it.next(), it.next()) else { continue };
        // Chỉ quan tâm vùng ghi được (payload giải nén nằm đây), bỏ vùng có file
        // ánh xạ (đã quét trên đĩa rồi) để đỡ trùng.
        let path = it.nth(3);
        let anon = match path {
            None => true,
            Some("[heap]") | Some("[stack]") => true,
            Some(p) => p.starts_with("[anon"),
        };
        if !perms.starts_with("rw") || !anon {
            continue;
        }
        let Some((s, e)) = range.split_once('-') else { continue };
        let (Ok(start), Ok(end)) = (u64::from_str_radix(s, 16), u64::from_str_radix(e, 16)) else { continue };
        if total >= MAX_TOTAL {
            break;
        }
        if let Some(buf) = read_region(&mut mem, start, end) {
            regions += 1;
            total += buf.len() as u64;
            findings.extend(scanner.scan_bytes(Path::new(&format!("mem:{pid}:{s}")), &buf));
        }
    }
    Ok((regions, total, findings))
}

/// Cho chương trình chạy trong hộp cát, chờ `dwell`, soi bộ nhớ rồi diệt.
pub fn detonate(scanner: &Scanner, program: &Path, args: &[String], dwell: Duration) -> Result<Report> {
    let start = Instant::now();
    let mut cmd = Command::new(program);
    cmd.args(args);
    // SAFETY: sandbox_child chỉ dùng syscall async-signal-safe.
    unsafe {
        cmd.pre_exec(|| sandbox_child());
    }
    let child = cmd.spawn().with_context(|| format!("không chạy được {}", program.display()))?;
    let pid = child.id() as i32;

    // Chờ nó tự giải nén.
    std::thread::sleep(dwell);

    // Dừng tiến trình để ảnh bộ nhớ ổn định khi đọc.
    unsafe { libc::kill(pid, libc::SIGSTOP) };
    let scan = scan_memory(scanner, pid);
    // Diệt hẳn.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
    }
    // Reap.
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };

    let (regions, bytes, findings) = scan?;
    Ok(Report { pid, regions_scanned: regions, bytes_scanned: bytes, findings, elapsed: start.elapsed() })
}

/// Detonation mẫu tự-giải-nén của chính khien, để minh họa.
pub fn detonate_self_unpack(scanner: &Scanner, secs: u64) -> Result<Report> {
    let exe = std::env::current_exe()?;
    let r = detonate(scanner, &exe, &[crate::sim::unpack_flag().to_string(), secs.to_string()], Duration::from_millis(300))?;
    if r.findings.is_empty() {
        bail!("detonation không soi thấy gì — mẫu có thể chưa kịp giải nén");
    }
    Ok(r)
}

pub fn print_report(r: &Report) {
    println!(
        "detonation pid={} soi {} vùng ({} KiB) trong {} ms",
        r.pid,
        r.regions_scanned,
        r.bytes_scanned / 1024,
        r.elapsed.as_millis()
    );
    for f in &r.findings {
        println!("  [{}] {} ({}) tại {}", f.severity, f.rule, f.layer, f.path.display());
    }
    if r.findings.is_empty() {
        println!("  (không thấy gì trong bộ nhớ)");
    }
}
