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

// ---------------------------------------------------------------------------
// Chế độ FID: sự kiện mang định danh thư mục + tên file thay vì fd. Nhờ vậy
// thấy được tạo, xóa, đổi tên — những thứ chế độ fd không báo. Tripwire dùng
// chế độ này để canh theo *tên* trong thư mục, không theo inode: thay file
// bằng đổi tên đè (như `sed -i`, `visudo`) vẫn bị thấy.

const FAN_EVENT_INFO_TYPE_FID: u8 = 1;
const FAN_EVENT_INFO_TYPE_DFID_NAME: u8 = 2;
const FAN_EVENT_INFO_TYPE_DFID: u8 = 3;
const MAX_HANDLE_SZ: usize = 128;

/// Sự kiện ở chế độ FID. `dir` là khóa định danh thư mục (so với `dir_key`).
pub struct FidEvent {
    pub mask: u64,
    pub pid: i32,
    pub dir: Vec<u8>,
    pub name: Option<std::ffi::OsString>,
}

#[repr(C)]
struct FileHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; MAX_HANDLE_SZ],
}

/// Khóa định danh một thư mục, cùng dạng với khóa trong `FidEvent::dir`.
pub fn dir_key(path: &Path) -> Result<Vec<u8>> {
    let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
    let mut fh = FileHandle { handle_bytes: MAX_HANDLE_SZ as u32, handle_type: 0, f_handle: [0; MAX_HANDLE_SZ] };
    let mut mount_id: libc::c_int = 0;
    let r = unsafe {
        libc::syscall(
            libc::SYS_name_to_handle_at,
            libc::AT_FDCWD,
            c.as_ptr(),
            &mut fh as *mut FileHandle,
            &mut mount_id as *mut libc::c_int,
            0,
        )
    };
    if r < 0 {
        return Err(std::io::Error::last_os_error()).with_context(|| format!("name_to_handle_at {}", path.display()));
    }
    Ok(handle_key(fh.handle_type, &fh.f_handle[..fh.handle_bytes as usize]))
}

fn handle_key(handle_type: i32, bytes: &[u8]) -> Vec<u8> {
    let mut k = handle_type.to_ne_bytes().to_vec();
    k.extend_from_slice(bytes);
    k
}

impl Fanotify {
    /// Nhóm chỉ báo (không chặn), báo thư mục + tên file.
    pub fn init_fid(nonblock: bool) -> Result<Self> {
        let mut flags = libc::FAN_CLASS_NOTIF | libc::FAN_CLOEXEC | libc::FAN_REPORT_DFID_NAME;
        if nonblock {
            flags |= libc::FAN_NONBLOCK;
        }
        let fd = unsafe { libc::fanotify_init(flags, (libc::O_RDONLY | libc::O_CLOEXEC) as u32) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error()).context("fanotify_init FID (cần CAP_SYS_ADMIN, kernel 5.9+)");
        }
        Ok(Self { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// Đọc một đợt sự kiện ở chế độ FID.
    pub fn read_fid(&self) -> Result<Vec<FidEvent>> {
        let mut buf = vec![0u8; 16 * 1024];
        let n = unsafe { libc::read(self.fd.as_raw_fd(), buf.as_mut_ptr() as *mut _, buf.len()) };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            if e.kind() == std::io::ErrorKind::WouldBlock {
                return Ok(Vec::new());
            }
            return Err(e).context("read fanotify");
        }
        Ok(parse_fid_events(&buf[..n as usize]))
    }
}

fn rd_u16(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_ne_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn rd_u32(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_ne_bytes(b.get(o..o + 4)?.try_into().ok()?))
}

/// Tách bộ đệm thành sự kiện. Đọc từng trường theo offset, có kiểm biên,
/// không ép kiểu con trỏ: bộ đệm do kernel ghi nhưng vẫn kiểm cho chắc.
pub fn parse_fid_events(buf: &[u8]) -> Vec<FidEvent> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while let (Some(len), Some(meta_len)) = (rd_u32(buf, off), rd_u16(buf, off + 6)) {
        let (len, meta_len) = (len as usize, meta_len as usize);
        if len < 24 || meta_len < 24 || off + len > buf.len() || buf[off + 4] != FANOTIFY_METADATA_VERSION {
            break;
        }
        let mask = u64::from_ne_bytes(buf[off + 8..off + 16].try_into().unwrap());
        let pid = rd_u32(buf, off + 20).unwrap_or(0) as i32;
        let mut ev = FidEvent { mask, pid, dir: Vec::new(), name: None };
        let mut io = off + meta_len;
        while io + 4 <= off + len {
            let ty = buf[io];
            let ilen = rd_u16(buf, io + 2).unwrap_or(0) as usize;
            if ilen < 4 || io + ilen > off + len {
                break;
            }
            let rec = &buf[io..io + ilen];
            // hdr(4) + fsid(8) + handle_bytes(4) + handle_type(4) + f_handle[...]
            if matches!(ty, FAN_EVENT_INFO_TYPE_DFID_NAME | FAN_EVENT_INFO_TYPE_DFID | FAN_EVENT_INFO_TYPE_FID) {
                if let (Some(hb), Some(ht)) = (rd_u32(rec, 12), rd_u32(rec, 16)) {
                    let hs = 20usize;
                    if let Some(h) = rec.get(hs..hs + hb as usize) {
                        if ev.dir.is_empty() && ty != FAN_EVENT_INFO_TYPE_FID {
                            ev.dir = handle_key(ht as i32, h);
                        }
                        if ty == FAN_EVENT_INFO_TYPE_DFID_NAME {
                            let rest = &rec[hs + hb as usize..];
                            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
                            use std::os::unix::ffi::OsStrExt;
                            let name = std::ffi::OsStr::from_bytes(&rest[..end]);
                            if !name.is_empty() && name != "." {
                                ev.name = Some(name.to_os_string());
                            }
                        }
                    }
                }
            }
            io += ilen;
        }
        out.push(ev);
        off += len;
    }
    out
}
