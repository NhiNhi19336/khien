//! Tường thành: canh các file trọng yếu của hệ thống (File Integrity
//! Monitoring). Ai sửa là báo ngay, kèm pid, qua fanotify FAN_MODIFY.
//!
//! Chỉ báo, không chặn: những file này (vd /etc/ld.so.preload) được hệ thống
//! đọc liên tục, chặn mở sẽ làm hỏng máy. Phát hiện thay đổi và truy ra kẻ sửa
//! là đủ mạnh và an toàn — đây là cách FIM chuẩn hoạt động.

use crate::fan::{self, Fanotify};
use crate::proc;
use anyhow::Result;
use serde::Serialize;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Các file mà chỉnh sửa gần như luôn đáng ngờ.
pub const CRITICAL: &[&str] = &[
    "/etc/ld.so.preload",   // tiêm thư viện toàn hệ thống (T1574.006)
    "/etc/passwd",          // thêm tài khoản
    "/etc/shadow",          // đổi mật khẩu
    "/etc/sudoers",         // leo quyền (T1548.003)
    "/etc/crontab",         // bám trụ (T1053.003)
    "/root/.ssh/authorized_keys", // cửa hậu SSH (T1098.004)
];

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub path: PathBuf,
    pub unix_ms: u128,
    pub process: Option<proc::ProcInfo>,
}

/// Đánh dấu những file tồn tại trong danh sách; trả về số file canh được.
fn mark_existing(fa: &Fanotify, paths: &[PathBuf]) -> Result<usize> {
    let mut n = 0;
    for p in paths {
        if p.exists() {
            // FAN_MODIFY: báo sau mỗi lần ghi. FAN_CLOSE_WRITE: báo khi đóng
            // file đã mở để ghi — ít ồn hơn.
            fa.mark(libc::FAN_MARK_ADD, libc::FAN_MODIFY | libc::FAN_CLOSE_WRITE, p)?;
            n += 1;
        }
    }
    Ok(n)
}

pub fn default_paths() -> Vec<PathBuf> {
    CRITICAL.iter().map(PathBuf::from).collect()
}

/// Canh danh sách file, gọi `on_change` mỗi lần có thay đổi. Chạy tới khi
/// `stop` được bật. Dùng poll có thời hạn để còn kiểm tra cờ dừng.
pub fn watch(paths: &[PathBuf], stop: &AtomicBool, mut on_change: impl FnMut(Change)) -> Result<()> {
    let fa = Fanotify::init_opts(false, true)?;
    let watched: std::collections::HashSet<PathBuf> =
        paths.iter().filter_map(|p| p.canonicalize().ok()).collect();
    let n = mark_existing(&fa, paths)?;
    eprintln!("khien tripwire: canh {n}/{} file trọng yếu", paths.len());
    let self_pid = std::process::id() as i32;
    while !stop.load(Ordering::Relaxed) {
        if !fa.wait(200)? {
            continue;
        }
        for ev in fa.read()? {
            let touched = ev.path();
            let is_watched = touched
                .as_ref()
                .and_then(|p| p.canonicalize().ok())
                .map(|p| watched.contains(&p))
                .unwrap_or(false);
            if is_watched && ev.pid != self_pid {
                on_change(Change {
                    path: touched.unwrap_or_default(),
                    unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    process: proc::read(ev.pid),
                });
            }
            fan::close_event(&ev);
        }
    }
    Ok(())
}

/// Canh có giới hạn thời gian; trả thay đổi đầu tiên. Dùng cho chấm điểm.
pub fn watch_once(paths: &[PathBuf], timeout_ms: i32) -> Result<Option<Change>> {
    let fa = Fanotify::init_opts(false, true)?;
    let watched: std::collections::HashSet<PathBuf> =
        paths.iter().filter_map(|p| p.canonicalize().ok()).collect();
    mark_existing(&fa, paths)?;
    let self_pid = std::process::id() as i32;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(0) as u64);
    loop {
        let left = deadline.saturating_duration_since(std::time::Instant::now()).as_millis() as i32;
        if left <= 0 || !fa.wait(left)? {
            return Ok(None);
        }
        for ev in fa.read()? {
            let touched = ev.path();
            let canon = touched.as_ref().and_then(|p| p.canonicalize().ok());
            let hit = canon.map(|p| watched.contains(&p)).unwrap_or(false);
            let pid = ev.pid;
            fan::close_event(&ev);
            if hit && pid != self_pid {
                return Ok(Some(Change {
                    path: touched.unwrap_or_default(),
                    unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    process: proc::read(pid),
                }));
            }
        }
    }
}

pub fn print_change(c: &Change, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(c) {
            println!("{s}");
        }
        return;
    }
    let who = c
        .process
        .as_ref()
        .map(|p| format!("pid={} exe={} cmd={:?}", p.pid, p.exe.as_deref().unwrap_or("?"), p.cmdline))
        .unwrap_or_else(|| "tiến trình đã thoát".into());
    println!("[FILE TRỌNG YẾU BỊ SỬA] {} bởi {}", c.path.display(), who);
}

/// Có đường dẫn nào trong danh sách tồn tại để canh không.
pub fn any_present(paths: &[PathBuf]) -> bool {
    paths.iter().any(|p| Path::new(p).exists())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_nonempty() {
        assert!(!default_paths().is_empty());
    }
}
