//! Bọc fanotify ở mức tối thiểu, dùng chung cho honeytoken (theo dõi truy cập)
//! và execgate (chặn exec trước khi tiến trình chạy).
//!
//! Cần CAP_SYS_ADMIN. fanotify cho biết pid của tiến trình gây ra sự kiện,
//! thứ inotify không có — nhờ đó biết *ai* chạm vào mồi hay *ai* đang exec.

use anyhow::{bail, Context, Result};
use std::fs::File;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;

// Cờ không có sẵn trong mọi phiên bản libc; khai báo tại chỗ cho chắc.
pub const FAN_OPEN_EXEC_PERM: u64 = 0x0004_0000;
const FANOTIFY_METADATA_VERSION: u8 = 3;

#[repr(C)]
struct EventMetadata {
    event_len: u32,
    vers: u8,
    reserved: u8,
    metadata_len: u16,
    mask: u64,
    fd: i32,
    pid: i32,
}

#[repr(C)]
struct Response {
    fd: i32,
    response: u32,
}

pub struct Fanotify {
    fd: OwnedFd,
}

/// Một sự kiện fanotify. `fd` là file được mở; đóng sau khi dùng.
pub struct Event {
    pub mask: u64,
    pub pid: i32,
    pub fd: RawFd,
}

impl Event {
    /// Đường dẫn thật của file gây sự kiện, qua /proc/self/fd.
    pub fn path(&self) -> Option<std::path::PathBuf> {
        std::fs::read_link(format!("/proc/self/fd/{}", self.fd)).ok()
    }
}

impl Fanotify {
    /// `content_class` = true để nhận được sự kiện *_PERM (chặn được).
    pub fn init(content_class: bool) -> Result<Self> {
        Self::init_opts(content_class, false)
    }

    pub fn init_opts(content_class: bool, nonblock: bool) -> Result<Self> {
        let class = if content_class { libc::FAN_CLASS_CONTENT } else { libc::FAN_CLASS_NOTIF };
        let mut flags = class | libc::FAN_CLOEXEC;
        if nonblock {
            flags |= libc::FAN_NONBLOCK;
        }
        let fd = unsafe { libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_CLOEXEC) as u32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("fanotify_init (cần CAP_SYS_ADMIN)");
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// Chờ tối đa `timeout_ms` cho tới khi có sự kiện. true = có thể đọc được.
    pub fn wait(&self, timeout_ms: i32) -> Result<bool> {
        let mut pfd = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let r = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
        if r < 0 {
            return Err(std::io::Error::last_os_error()).context("poll fanotify");
        }
        Ok(r > 0 && pfd.revents & libc::POLLIN != 0)
    }

    pub fn mark(&self, flags: u32, mask: u64, path: &Path) -> Result<()> {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        let r = unsafe {
            libc::fanotify_mark(self.fd.as_raw_fd(), flags | libc::FAN_MARK_ADD, mask, libc::AT_FDCWD, c.as_ptr())
        };
        if r < 0 {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("fanotify_mark {}", path.display()));
        }
        Ok(())
    }

    /// Đọc một đợt sự kiện (chặn tới khi có).
    pub fn read(&self) -> Result<Vec<Event>> {
        let mut buf = [0u8; 4096];
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            return Err(std::io::Error::last_os_error()).context("read fanotify");
        }
        let mut out = Vec::new();
        let mut off = 0usize;
        let meta_sz = std::mem::size_of::<EventMetadata>();
        while off + meta_sz <= n as usize {
            // An toàn: buf đủ lớn, đọc đúng kích thước struct đã căn chỉnh.
            let m = unsafe { &*(buf.as_ptr().add(off) as *const EventMetadata) };
            if m.vers != FANOTIFY_METADATA_VERSION {
                bail!("phiên bản fanotify lạ: {}", m.vers);
            }
            out.push(Event { mask: m.mask, pid: m.pid, fd: m.fd });
            if m.event_len == 0 {
                break;
            }
            off += m.event_len as usize;
        }
        Ok(out)
    }

    /// Trả lời sự kiện quyền: cho (allow) hay chặn (deny).
    pub fn respond(&self, ev: &Event, allow: bool) -> Result<()> {
        let resp = Response { fd: ev.fd, response: if allow { libc::FAN_ALLOW } else { libc::FAN_DENY } };
        let n = unsafe {
            libc::write(self.fd.as_raw_fd(), &resp as *const _ as *const _, std::mem::size_of::<Response>())
        };
        if n < 0 {
            return Err(std::io::Error::last_os_error()).context("write fanotify response");
        }
        Ok(())
    }
}

/// Đóng fd của một sự kiện.
pub fn close_event(ev: &Event) {
    if ev.fd >= 0 {
        // Lấy quyền sở hữu rồi thả để đóng đúng một lần.
        drop(unsafe { File::from_raw_fd(ev.fd) });
    }
}
