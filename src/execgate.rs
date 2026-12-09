//! Cổng chặn exec: dùng FAN_OPEN_EXEC_PERM để xét mỗi lần một file sắp được
//! chạy, *trước khi* nó chạy dòng đầu. Khớp khiên hành động "kill" thì từ chối
//! luôn (execve trả về EPERM). Đây là bản vá cho điểm yếu độ trễ của polling.
//!
//! Giới hạn thành thật: fanotify theo mount nên bắt được file chạy trên đĩa,
//! không bắt được chạy từ memfd (không nằm trên mount nào). memfd vẫn để lớp
//! polling lo. Bản production nên dùng eBPF LSM (bpf_prog_type lsm) để bao cả
//! hai; fanotify cho đúng cam kết "chặn trước khi chạy" mà chạy được ngay.

use crate::fan::{self, Fanotify, FAN_OPEN_EXEC_PERM};
use crate::proc::ProcInfo;
use crate::rules::{Action, ShieldRule};
use anyhow::Result;
use serde::Serialize;
use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

/// Dựng ProcInfo cho tiến trình đang gọi execve. Khác với proc::read: file
/// *sắp chạy* là `exe_about_to_run` (từ fd sự kiện), không phải exe hiện tại.
fn exec_context(pid: i32, exe_about_to_run: Option<String>, fd: i32) -> ProcInfo {
    let base = crate::proc::read(pid);
    let parent_comm = base.as_ref().map(|b| b.parent_comm.clone()).unwrap_or_default();
    let cmdline = base.as_ref().map(|b| b.cmdline.clone()).unwrap_or_default();
    let ppid = base.as_ref().map(|b| b.ppid).unwrap_or(0);
    let ancestors = base.map(|b| b.ancestors).unwrap_or_default();
    ProcInfo {
        pid,
        ppid,
        comm: String::new(),
        exe: exe_about_to_run,
        exe_deleted: false,
        exe_setid: fd_setid(fd),
        cmdline,
        parent_comm,
        ancestors,
    }
}

fn fd_setid(fd: i32) -> bool {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    unsafe { libc::fstat(fd, &mut st) == 0 && st.st_mode & 0o6000 != 0 }
}

#[derive(Serialize)]
struct Decision<'a> {
    verdict: &'a str,
    rule: &'a str,
    process: &'a ProcInfo,
}

/// In một quyết định có luật khớp: CHẶN / SẼ CHẶN (luật kill), BÁO (luật alert).
pub fn print_decision(p: &ProcInfo, rule: &ShieldRule, dry_run: bool, json: bool) {
    let tag = match (rule.action, dry_run) {
        (Action::Kill, false) => "CHẶN",
        (Action::Kill, true) => "SẼ CHẶN",
        _ => "BÁO",
    };
    if json {
        if let Ok(s) = serde_json::to_string(&Decision { verdict: tag, rule: &rule.name, process: p }) {
            println!("{s}");
        }
        return;
    }
    println!(
        "[{tag}] exec {} (parent={}) {} {}",
        p.exe.as_deref().unwrap_or("?"),
        p.parent_comm,
        if tag == "BÁO" { "khớp" } else { "vi phạm" },
        rule.name
    );
}

/// Khớp khiên kill nào cũng là lý do từ chối exec.
fn should_deny<'a>(rules: &'a [ShieldRule], p: &ProcInfo) -> Option<&'a ShieldRule> {
    rules.iter().find(|r| r.action == Action::Kill && r.matches(p))
}

/// Luật khớp để báo cáo: ưu tiên luật kill, không có thì luật alert. Luật
/// alert chỉ được báo, không làm exec bị từ chối. Xét ở đây thì luật alert
/// không còn lọt tiến trình chạy rất ngắn như khi chỉ có lớp polling.
fn matching<'a>(rules: &'a [ShieldRule], p: &ProcInfo) -> Option<&'a ShieldRule> {
    should_deny(rules, p).or_else(|| rules.iter().find(|r| r.action == Action::Alert && r.matches(p)))
}

pub struct GateStats {
    pub denied: Arc<AtomicU64>,
    pub allowed: Arc<AtomicU64>,
    pub stop: Arc<AtomicBool>,
}

impl Default for GateStats {
    fn default() -> Self {
        Self { denied: Arc::new(AtomicU64::new(0)), allowed: Arc::new(AtomicU64::new(0)), stop: Arc::new(AtomicBool::new(false)) }
    }
}

/// Gắn cổng lên mount chứa `mount_point`. Mỗi exec trên mount đó bị xét.
/// Chạy tới khi `stats.stop` được bật. `dry_run` chỉ ghi, không từ chối.
pub fn run(
    mount_point: &Path,
    rules: Vec<ShieldRule>,
    dry_run: bool,
    stats: &GateStats,
    mut on_decision: impl FnMut(&ProcInfo, Option<&ShieldRule>),
) -> Result<()> {
    let fa = Fanotify::init(true)?;
    // Dấu theo cả hệ tập tin, không theo một mount: systemd (ProtectSystem,
    // PrivateTmp) chạy khien trong không gian mount riêng, và dấu trên mount
    // của riêng khien thì không thấy exec của tiến trình ngoài đó. Dấu hệ tập
    // tin bắt mọi exec trên hệ tập tin ấy, qua bất kỳ mount hay bind mount nào.
    fa.mark(libc::FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC_PERM, mount_point)?;
    let self_pid = std::process::id() as i32;
    while !stats.stop.load(Ordering::Relaxed) {
        // Poll có thời hạn để còn kiểm tra cờ dừng, thay vì chặn cứng ở read.
        if !fa.wait(200)? {
            continue;
        }
        let events = fa.read()?;
        for ev in &events {
            let exe = ev.path().map(|p| p.to_string_lossy().into_owned());
            let decision_deny = if ev.pid == self_pid {
                None // không tự chặn mình
            } else {
                let p = exec_context(ev.pid, exe.clone(), ev.fd);
                let rule = matching(&rules, &p);
                on_decision(&p, rule);
                rule.filter(|r| r.action == Action::Kill).map(|r| r.name.clone())
            };
            let allow = dry_run || decision_deny.is_none();
            fa.respond(ev, allow)?;
            if allow {
                stats.allowed.fetch_add(1, Ordering::Relaxed);
            } else {
                stats.denied.fetch_add(1, Ordering::Relaxed);
            }
            fan::close_event(ev);
        }
    }
    Ok(())
}

/// Tìm điểm mount chứa một đường dẫn (đi ngược lên tới khi đổi thiết bị).
pub fn mount_of(path: &Path) -> std::path::PathBuf {
    let canon = path.canonicalize().unwrap_or_else(|_| path.to_owned());
    let dev_of = |p: &Path| -> Option<u64> {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(p).ok().map(|m| m.dev())
    };
    let target_dev = dev_of(&canon);
    let mut cur = canon.as_path();
    while let Some(parent) = cur.parent() {
        if dev_of(parent) != target_dev {
            break;
        }
        cur = parent;
    }
    cur.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules;

    fn proc(parent: &str, exe: &str) -> ProcInfo {
        ProcInfo { pid: 9, ppid: 1, comm: String::new(), exe: Some(exe.into()), exe_deleted: false, exe_setid: false, cmdline: String::new(), parent_comm: parent.into(), ancestors: vec![parent.into()] }
    }

    #[test]
    fn denies_web_shell_exec() {
        let r = rules::load_shields(None).unwrap();
        assert!(should_deny(&r, &proc("nginx", "/bin/sh")).is_some());
        assert!(should_deny(&r, &proc("cron", "/usr/bin/python3")).is_none());
    }

    #[test]
    fn mount_of_root_is_a_mount() {
        // "/" luôn là một điểm mount.
        assert_eq!(mount_of(Path::new("/")), Path::new("/"));
    }
}
