//! Đọc thông tin tiến trình từ /proc.

use serde::Serialize;
use std::fs;

#[derive(Debug, Clone, Serialize)]
pub struct ProcInfo {
    pub pid: i32,
    pub ppid: i32,
    pub comm: String,
    /// Đường dẫn file chạy, đã bỏ hậu tố " (deleted)".
    pub exe: Option<String>,
    pub exe_deleted: bool,
    /// File chạy có bit setuid/setgid.
    pub exe_setid: bool,
    pub cmdline: String,
    pub parent_comm: String,
    /// comm của các đời cha, gần nhất trước (cha, ông, ...), tối đa ANCESTOR_DEPTH.
    pub ancestors: Vec<String>,
}

/// Số đời cha đọc lên. Đủ cho chuỗi web server -> công cụ -> shell, mà
/// không phải đi tới tận init với mọi tiến trình.
pub const ANCESTOR_DEPTH: usize = 6;

impl ProcInfo {
    pub fn exe_name(&self) -> Option<&str> {
        self.exe.as_deref().map(|e| e.rsplit('/').next().unwrap_or(e))
    }
}

/// Khóa nhận diện một "đời" tiến trình. exec() giữ nguyên pid và thời điểm
/// bắt đầu nhưng đổi file chạy, nên exe nằm trong khóa: sau exec tiến trình
/// được xét lại.
pub type ProcKey = (i32, u64, Option<String>);

pub fn list_pids() -> Vec<i32> {
    let Ok(rd) = fs::read_dir("/proc") else { return Vec::new() };
    rd.filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok()).collect()
}

/// (comm, ppid, starttime) từ /proc/<pid>/stat.
fn stat(pid: i32) -> Option<(String, i32, u64)> {
    let s = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    // comm nằm trong ngoặc và có thể chứa dấu cách hoặc ngoặc, nên tìm ')' cuối.
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open + 1..close)?.to_owned();
    let rest: Vec<&str> = s.get(close + 1..)?.split_whitespace().collect();
    // Sau comm: [0]=state [1]=ppid ... [19]=starttime (trường thứ 22).
    let ppid = rest.get(1)?.parse().ok()?;
    let start = rest.get(19)?.parse().ok()?;
    Some((comm, ppid, start))
}

fn exe_link(pid: i32) -> Option<String> {
    fs::read_link(format!("/proc/{pid}/exe")).ok().map(|p| p.to_string_lossy().into_owned())
}

pub fn key(pid: i32) -> Option<ProcKey> {
    let (_, _, start) = stat(pid)?;
    Some((pid, start, exe_link(pid)))
}

pub fn read(pid: i32) -> Option<ProcInfo> {
    let (comm, ppid, _) = stat(pid)?;
    let (exe, exe_deleted) = match exe_link(pid) {
        Some(e) => match e.strip_suffix(" (deleted)") {
            Some(base) => (Some(base.to_owned()), true),
            None => (Some(e), false),
        },
        None => (None, false),
    };
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"))
        .map(|b| {
            b.split(|&c| c == 0)
                .filter(|s| !s.is_empty())
                .map(String::from_utf8_lossy)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_default();
    let ancestors = ancestors(ppid);
    let parent_comm = ancestors.first().cloned().unwrap_or_default();
    let exe_setid = fs::metadata(format!("/proc/{pid}/exe")).is_ok_and(|m| is_setid(&m));
    Some(ProcInfo { pid, ppid, comm, exe, exe_deleted, exe_setid, cmdline, parent_comm, ancestors })
}

pub fn is_setid(m: &fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    m.permissions().mode() & 0o6000 != 0
}

/// comm của `pid` và các đời cha của nó, dừng ở init hoặc khi tiến trình mất.
pub fn ancestors(mut pid: i32) -> Vec<String> {
    let mut out = Vec::new();
    while pid > 0 && out.len() < ANCESTOR_DEPTH {
        let Some((comm, ppid, _)) = stat(pid) else { break };
        out.push(comm);
        if pid == 1 {
            break;
        }
        pid = ppid;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_self() {
        let me = std::process::id() as i32;
        let p = read(me).expect("đọc được chính mình");
        assert_eq!(p.pid, me);
        assert!(p.exe.is_some());
        assert!(key(me).is_some());
    }
}
