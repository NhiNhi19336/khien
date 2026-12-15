//! Chạy bằng root thì chỉ nạp file điều khiển khien khi người thường không
//! sửa được nó; ai sửa được là tự thêm mình vào danh sách cho phép.

use anyhow::{bail, Context, Result};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// Thư mục sticky (như /tmp) vẫn tin được: người khác không thay được file của root trong đó.
fn why_untrusted(uid: u32, mode: u32, is_dir: bool) -> Option<&'static str> {
    if uid != 0 {
        return Some("không thuộc root");
    }
    if mode & 0o022 != 0 && !(is_dir && mode & 0o1000 != 0) {
        return Some("nhóm hoặc người khác ghi được");
    }
    None
}

/// Trả về đường dẫn thật (đã gỡ symlink) để đọc; khi là root, file và mọi thư mục cha phải đạt.
pub fn checked(p: &Path) -> Result<PathBuf> {
    let real = p.canonicalize().with_context(|| format!("không mở được {}", p.display()))?;
    // SAFETY: geteuid không có điều kiện trước và không lỗi.
    if unsafe { libc::geteuid() } != 0 {
        return Ok(real);
    }
    for a in real.ancestors() {
        let m = std::fs::metadata(a).with_context(|| format!("không đọc được quyền của {}", a.display()))?;
        if let Some(why) = why_untrusted(m.uid(), m.mode(), m.is_dir()) {
            bail!("từ chối nạp {}: {} {}. Chuyển file vào thư mục chỉ root ghi được, vd /etc/khien", p.display(), a.display(), why);
        }
    }
    Ok(real)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{set_permissions, Permissions};
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn rules() {
        assert_eq!(why_untrusted(0, 0o100644, false), None);
        assert_eq!(why_untrusted(0, 0o040755, true), None);
        assert_eq!(why_untrusted(0, 0o041777, true), None); // /tmp
        assert!(why_untrusted(1000, 0o100600, false).is_some());
        assert!(why_untrusted(0, 0o100620, false).is_some());
        assert!(why_untrusted(0, 0o041777, false).is_some()); // sticky chỉ có nghĩa với thư mục
        assert!(why_untrusted(0, 0o040777, true).is_some());
    }

    // CI chạy test này bằng sudo (xem ci.yml).
    #[test]
    fn root_refuses_writable_file() {
        if unsafe { libc::geteuid() } != 0 {
            eprintln!("bỏ qua: cần root");
            return;
        }
        let dir = std::env::temp_dir().join(format!("khien-trust-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("khien.toml");
        std::fs::write(&f, "").unwrap();
        let mode = |p: &Path, m| set_permissions(p, Permissions::from_mode(m)).unwrap();
        mode(&dir, 0o700);
        mode(&f, 0o600);
        assert!(checked(&f).is_ok());
        mode(&f, 0o666);
        assert!(checked(&f).is_err());
        mode(&f, 0o600);
        mode(&dir, 0o777);
        assert!(checked(&f).is_err(), "thư mục cha ai cũng ghi được thì thay được file");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
