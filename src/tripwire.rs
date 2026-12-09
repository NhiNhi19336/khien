//! Tường thành: canh các file và thư mục trọng yếu của hệ thống (File
//! Integrity Monitoring). Ai sửa, tạo, xóa hay thay file là báo ngay, kèm pid.
//!
//! Canh theo *tên trong thư mục* (fanotify chế độ FID), không theo inode.
//! Canh inode thì có hai lỗ, đã đo được bằng Atomic Red Team: file chưa tồn
//! tại (vd /etc/ld.so.preload) không đánh dấu được, và `sed -i`/`visudo` thay
//! file bằng đổi tên đè làm mất dấu inode cũ — từ đó trở đi mù hẳn với file đó.
//!
//! Chỉ báo, không chặn: những file này được hệ thống đọc liên tục, chặn sẽ
//! làm hỏng máy. Phát hiện thay đổi và truy ra kẻ sửa là cách FIM chuẩn.

use crate::fan::{self, Fanotify};
use crate::proc;
use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// File và thư mục (kết thúc bằng `/`) mà thay đổi gần như luôn đáng ngờ,
/// hoặc ít nhất đáng có người xem.
pub const CRITICAL: &[&str] = &[
    "/etc/ld.so.preload",         // tiêm thư viện toàn hệ thống (T1574.006)
    "/etc/ld.so.conf.d/",         // thêm đường dẫn thư viện (T1574.006)
    "/etc/passwd",                // thêm tài khoản (T1136.001)
    "/etc/shadow",                // đổi mật khẩu
    "/etc/sudoers",               // leo quyền (T1548.003)
    "/etc/sudoers.d/",            // leo quyền (T1548.003)
    "/etc/crontab",               // bám trụ (T1053.003)
    "/etc/cron.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/var/spool/cron/crontabs/",  // crontab từng người dùng (Debian)
    "/var/spool/cron/",           // crontab từng người dùng (RHEL)
    "/etc/systemd/system/",       // dịch vụ bám trụ (T1543.002)
    "/etc/profile.d/",            // chạy khi đăng nhập (T1546.004)
    "/root/.ssh/authorized_keys", // cửa hậu SSH (T1098.004)
    "/etc/ld.so.conf",            // đường dẫn thư viện (T1574.006)
    "/etc/group",                 // thêm vào nhóm sudo/admin (T1098)
    "/etc/gshadow",
    "/etc/rc.local",              // script lúc khởi động (T1037.004)
    "/etc/init.d/",               // script khởi động kiểu cũ (T1037)
    "/etc/update-motd.d/",        // chạy khi có người đăng nhập (T1037)
    "/etc/pam.d/",                // cửa hậu xác thực (T1556.003)
    "/etc/ssh/sshd_config",       // nới cấu hình SSH (T1098)
    "/etc/environment",           // biến môi trường toàn hệ thống
    "/etc/profile",               // chạy khi đăng nhập (T1546.004)
    "/etc/bash.bashrc",           // chạy khi mở shell (T1546.004)
    "/etc/xdg/autostart/",        // chạy khi vào desktop (T1547.013)
    "/etc/udev/rules.d/",         // chạy khi cắm thiết bị (T1546.017)
    "/etc/modules",               // nạp module lúc khởi động (T1547.006)
    "/etc/modules-load.d/",
    "/etc/systemd/user/",         // dịch vụ người dùng (T1543.002)
    "/usr/lib/systemd/system/",   // dịch vụ hệ thống; cập nhật gói cũng đổi
    "/usr/lib/systemd/user/",
    "/var/spool/cron/atjobs/",    // hẹn giờ bằng at (T1053.002)
];

/// File khởi động trong thư mục nhà của một tài khoản: sửa chúng là cách
/// bám trụ phổ biến nhất khi không có root.
pub const USER_FILES: &[&str] = &[
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".ssh/authorized_keys",
    ".ssh/rc",
    ".config/autostart/",
    ".config/systemd/user/",
];

pub fn user_paths(home: &Path) -> Vec<PathBuf> {
    USER_FILES
        .iter()
        .map(|f| {
            let mut p = home.join(f.trim_end_matches('/')).into_os_string();
            if f.ends_with('/') {
                p.push("/");
            }
            PathBuf::from(p)
        })
        .collect()
}

#[derive(Debug, Clone, Serialize)]
pub struct Change {
    pub path: PathBuf,
    /// sửa / tạo / xóa / đổi tên tới / đổi tên đi / đổi quyền
    pub event: &'static str,
    pub unix_ms: u128,
    pub process: Option<proc::ProcInfo>,
}

pub fn default_paths() -> Vec<PathBuf> {
    CRITICAL.iter().map(PathBuf::from).collect()
}

/// Có đường dẫn nào canh được không (thư mục chứa nó tồn tại).
pub fn any_present(paths: &[PathBuf]) -> bool {
    paths.iter().any(|p| nearest_existing(&target_of(p)).is_some())
}

/// Canh cái gì trong một thư mục.
#[derive(Debug, Default)]
struct Scope {
    all: bool,
    names: HashSet<OsString>,
}

/// Một mục cần canh: thư mục và tên trong đó (None = cả thư mục).
#[derive(Debug, Clone, PartialEq)]
struct Target {
    dir: PathBuf,
    name: Option<OsString>,
}

fn target_of(p: &Path) -> Target {
    let is_dir = p.as_os_str().as_encoded_bytes().ends_with(b"/") || p.is_dir();
    match (is_dir, p.parent(), p.file_name()) {
        (false, Some(dir), Some(name)) => Target { dir: dir.to_path_buf(), name: Some(name.to_os_string()) },
        _ => Target { dir: p.to_path_buf(), name: None },
    }
}

/// Nếu thư mục của mục chưa tồn tại, canh thành phần đầu tiên còn thiếu ở
/// thư mục tổ tiên gần nhất. Vd /root/.ssh chưa có thì canh tên `.ssh` trong
/// /root; khi nó được tạo thì đánh dấu lại để canh sâu hơn.
fn nearest_existing(t: &Target) -> Option<Target> {
    if t.dir.is_dir() {
        return Some(t.clone());
    }
    let mut missing = t.dir.clone();
    loop {
        let parent = missing.parent()?.to_path_buf();
        if parent.is_dir() {
            return Some(Target { dir: parent, name: missing.file_name().map(|n| n.to_os_string()) });
        }
        missing = parent;
    }
}

const MASK: u64 = libc::FAN_MODIFY
    | libc::FAN_CLOSE_WRITE
    | libc::FAN_ATTRIB
    | libc::FAN_CREATE
    | libc::FAN_DELETE
    | libc::FAN_MOVED_FROM
    | libc::FAN_MOVED_TO
    | libc::FAN_ONDIR
    | libc::FAN_EVENT_ON_CHILD;

struct Watcher {
    fa: Fanotify,
    paths: Vec<PathBuf>,
    /// khóa thư mục -> (đường dẫn, phạm vi canh)
    dirs: HashMap<Vec<u8>, (PathBuf, Scope)>,
    self_pid: i32,
    /// Chống lặp: mỗi lần ghi sinh một FAN_MODIFY; gộp theo (pid, file).
    recent: HashMap<(i32, PathBuf), Instant>,
}

impl Watcher {
    fn new(paths: &[PathBuf], nonblock: bool) -> Result<Self> {
        let mut w = Self {
            fa: Fanotify::init_fid(nonblock)?,
            paths: paths.to_vec(),
            dirs: HashMap::new(),
            self_pid: std::process::id() as i32,
            recent: HashMap::new(),
        };
        w.arm();
        Ok(w)
    }

    /// Đánh dấu (lại) mọi thư mục cần canh. Gọi lại được: đánh dấu trùng vô hại.
    fn arm(&mut self) -> usize {
        self.dirs.clear();
        let mut ok = 0;
        for p in &self.paths {
            let Some(t) = nearest_existing(&target_of(p)) else { continue };
            let Ok(key) = fan::dir_key(&t.dir) else { continue };
            if self.fa.mark(libc::FAN_MARK_ADD, MASK, &t.dir).is_err() {
                continue;
            }
            let entry = self.dirs.entry(key).or_insert_with(|| (t.dir.clone(), Scope::default()));
            match t.name {
                Some(n) => {
                    entry.1.names.insert(n);
                }
                None => entry.1.all = true,
            }
            ok += 1;
        }
        ok
    }

    /// Đọc sự kiện có sẵn, trả các thay đổi đáng báo.
    fn poll(&mut self) -> Result<Vec<Change>> {
        let mut out = Vec::new();
        let mut rearm = false;
        for ev in self.fa.read_fid()? {
            if ev.mask & libc::FAN_Q_OVERFLOW != 0 {
                eprintln!("khien tripwire: hàng đợi sự kiện tràn, có thể sót thay đổi");
                continue;
            }
            let (Some((dir, scope)), Some(name)) = (self.dirs.get(&ev.dir), ev.name.as_ref()) else {
                continue;
            };
            if !(scope.all || scope.names.contains(name)) || ev.pid == self.self_pid {
                continue;
            }
            let path = dir.join(name);
            if ev.mask & libc::FAN_ONDIR != 0 && ev.mask & (libc::FAN_CREATE | libc::FAN_MOVED_TO) != 0 {
                rearm = true; // thư mục cha còn thiếu vừa xuất hiện
            }
            let now = Instant::now();
            let key = (ev.pid, path.clone());
            let structural = ev.mask & (libc::FAN_CREATE | libc::FAN_DELETE | libc::FAN_MOVED_FROM | libc::FAN_MOVED_TO) != 0;
            if !structural {
                if let Some(t) = self.recent.get(&key) {
                    if now.duration_since(*t) < Duration::from_secs(1) {
                        continue;
                    }
                }
            }
            self.recent.insert(key, now);
            out.push(Change {
                path,
                event: describe(ev.mask),
                unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                process: proc::read(ev.pid),
            });
        }
        if rearm {
            self.arm();
        }
        if self.recent.len() > 4096 {
            let cutoff = Instant::now() - Duration::from_secs(5);
            self.recent.retain(|_, t| *t > cutoff);
        }
        Ok(out)
    }
}

fn describe(mask: u64) -> &'static str {
    if mask & libc::FAN_CREATE != 0 {
        "tạo"
    } else if mask & libc::FAN_MOVED_TO != 0 {
        "đổi tên tới"
    } else if mask & libc::FAN_MOVED_FROM != 0 {
        "đổi tên đi"
    } else if mask & libc::FAN_DELETE != 0 {
        "xóa"
    } else if mask & libc::FAN_ATTRIB != 0 && mask & (libc::FAN_MODIFY | libc::FAN_CLOSE_WRITE) == 0 {
        "đổi quyền"
    } else {
        "sửa"
    }
}

/// Canh danh sách, gọi `on_change` mỗi lần có thay đổi. Chạy tới khi `stop`
/// được bật. Dùng poll có thời hạn để còn kiểm tra cờ dừng.
pub fn watch(paths: &[PathBuf], stop: &AtomicBool, mut on_change: impl FnMut(Change)) -> Result<()> {
    let mut w = Watcher::new(paths, true)?;
    eprintln!("khien tripwire: canh {} mục trong {} thư mục", paths.len(), w.dirs.len());
    while !stop.load(Ordering::Relaxed) {
        if !w.fa.wait(200)? {
            continue;
        }
        for c in w.poll()? {
            on_change(c);
        }
    }
    Ok(())
}

/// Canh có giới hạn thời gian; trả thay đổi đầu tiên. Dùng cho chấm điểm.
pub fn watch_once(paths: &[PathBuf], timeout_ms: i32) -> Result<Option<Change>> {
    let mut w = Watcher::new(paths, true)?;
    let deadline = Instant::now() + Duration::from_millis(timeout_ms.max(0) as u64);
    loop {
        let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
        if left <= 0 || !w.fa.wait(left)? {
            return Ok(None);
        }
        if let Some(c) = w.poll()?.into_iter().next() {
            return Ok(Some(c));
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
    println!("[FILE TRỌNG YẾU] {} {} bởi {}", c.event, c.path.display(), who);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_nonempty() {
        assert!(!default_paths().is_empty());
    }

    #[test]
    fn user_paths_keep_dir_marker() {
        let v = user_paths(Path::new("/home/a"));
        assert!(v.contains(&PathBuf::from("/home/a/.bashrc")));
        let auto = v.iter().find(|p| p.to_string_lossy().contains("autostart")).unwrap();
        assert!(auto.as_os_str().as_encoded_bytes().ends_with(b"/"));
        assert_eq!(target_of(auto).name, None, "thư mục phải canh cả thư mục");
    }

    #[test]
    fn target_split() {
        let t = target_of(Path::new("/etc/cron.d/"));
        assert_eq!(t, Target { dir: "/etc/cron.d/".into(), name: None });
        let t = target_of(Path::new("/nonexistent-x/file"));
        assert_eq!(t, Target { dir: "/nonexistent-x".into(), name: Some("file".into()) });
    }

    #[test]
    fn missing_parent_watches_ancestor() {
        let t = target_of(Path::new("/tmp/khien-nope-a/b/c"));
        let n = nearest_existing(&t).unwrap();
        assert_eq!(n.dir, PathBuf::from("/tmp"));
        assert_eq!(n.name, Some("khien-nope-a".into()));
    }

    #[test]
    fn parse_rejects_truncated() {
        assert!(fan::parse_fid_events(&[0u8; 10]).is_empty());
        let mut b = vec![0u8; 24];
        b[0] = 200; // event_len vượt bộ đệm
        b[4] = 3;
        b[6] = 24;
        assert!(fan::parse_fid_events(&b).is_empty());
    }
}
