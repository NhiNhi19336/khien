//! Chỉ nạp file điều khiển khien khi người thường không sửa được nó.
//!
//! Cấu hình, luật và mô hình baseline quyết định cái gì được phép. Nếu khien
//! chạy bằng root mà đọc một file do tài khoản khác ghi được, tài khoản đó tự
//! thêm mình vào danh sách cho phép hoặc bật `dry_run`. Thiếu điều kiện an
//! toàn thì từ chối chạy, không chạy tạm.

use anyhow::{bail, Context, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Lý do không tin một file hay thư mục, `None` nếu tin được.
/// Thư mục có bit sticky (như /tmp) được chấp nhận: người khác không thay
/// được file của root trong đó.
pub fn why_untrusted(uid: u32, mode: u32, is_dir: bool) -> Option<&'static str> {
    if uid != 0 {
        return Some("không thuộc root");
    }
    if mode & 0o022 != 0 && !(is_dir && mode & 0o1000 != 0) {
        return Some("nhóm hoặc người khác ghi được");
    }
    None
}

/// Trả về đường dẫn thật (đã gỡ symlink) để đọc. Khi chạy bằng root, file
/// và mọi thư mục cha phải qua `why_untrusted`. Không phải root thì bỏ qua:
/// tiến trình chỉ có quyền của chính người đó.
pub fn checked(p: &Path) -> Result<PathBuf> {
    let real = p.canonicalize().with_context(|| format!("không mở được {}", p.display()))?;
    // SAFETY: geteuid không có điều kiện trước và không lỗi.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(real);
    }
    for a in real.ancestors() {
        let m = std::fs::metadata(a).with_context(|| format!("không đọc được quyền của {}", a.display()))?;
        if let Some(why) = why_untrusted(m.uid(), m.mode(), m.is_dir()) {
            bail!(
                "từ chối nạp {}: {} {}. Sửa: sudo chown root:root {} && sudo chmod go-w {}",
                p.display(),
                a.display(),
                why,
                a.display(),
                a.display()
            );
        }
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rules() {
        assert_eq!(why_untrusted(0, 0o100600, false), None);
        assert_eq!(why_untrusted(0, 0o100644, false), None);
        assert_eq!(why_untrusted(0, 0o040755, true), None);
        assert_eq!(why_untrusted(0, 0o041777, true), None); // /tmp
        assert!(why_untrusted(1000, 0o100600, false).is_some());
        assert!(why_untrusted(0, 0o100666, false).is_some());
        assert!(why_untrusted(0, 0o100620, false).is_some());
        assert!(why_untrusted(0, 0o041777, false).is_some()); // sticky chỉ có nghĩa với thư mục
        assert!(why_untrusted(0, 0o040777, true).is_some());
    }

    #[test]
    fn root_refuses_writable_file() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("bỏ qua: cần root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("khien-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let f = dir.join("khien.toml");
        std::fs::write(&f, "").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(checked(&f).is_ok());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(checked(&f).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(checked(&f).is_err(), "thư mục cha ai cũng ghi được thì thay được file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
