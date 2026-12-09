//! Mồi nhử (honeytoken): file giả trông như bí mật, đặt trên máy mình. Ai đọc
//! hoặc đem đi là lộ ngay — vì fanotify báo pid của kẻ chạm vào.
//!
//! Đây là bản hợp pháp của ý "dữ liệu tự tố cáo bị đánh cắp": mọi thứ nằm trên
//! sân nhà, báo về máy mình, không tiêm vào mã độc của ai. Mạnh bất đối xứng:
//! tiến trình bình thường không có lý do đọc file bí mật mà nó không đặt, nên
//! gần như không báo nhầm, mà kẻ dò tìm bí mật thì chắc chắn vấp phải.

use crate::fan::{self, Fanotify};
use crate::proc;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Mỗi mồi mang một chuỗi canary riêng để sau này nhận ra nếu nó rò ra nơi
/// khác (log, dòng lệnh, lưu lượng).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Decoy {
    pub path: PathBuf,
    pub canary: String,
    pub kind: String,
}

fn canary() -> String {
    // Không cần ngẫu nhiên mật mã; chỉ cần khó trùng. Lấy thời gian + địa chỉ.
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let salt = &ns as *const _ as usize;
    format!("KHIEN-CANARY-{ns:x}-{salt:x}")
}

/// Nội dung mồi: trông thật, nhưng vô giá trị và nhúng canary.
fn body(kind: &str, c: &str) -> String {
    match kind {
        "aws" => format!(
            "[default]\naws_access_key_id = AKIA{0:.016}\naws_secret_access_key = {1}\n# {1}\n",
            c.replace('-', "").to_uppercase(),
            c
        ),
        "env" => format!("DB_HOST=10.0.0.9\nDB_USER=admin\nDB_PASS={c}\nSTRIPE_KEY=sk_live_{c}\n"),
        "ssh" => format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{c}\n(khong phai khoa that)\n-----END OPENSSH PRIVATE KEY-----\n"),
        "git" => format!("https://deploy:{c}@github.com\n"),
        _ => format!("# {c}\n"),
    }
}

/// Tên file mồi theo loại.
pub fn file_name(kind: &str) -> &'static str {
    match kind {
        "aws" => "credentials",
        "env" => ".env.prod",
        "ssh" => "id_rsa_backup",
        "git" => ".git-credentials",
        _ => "secret.txt",
    }
}

pub const KINDS: &[&str] = &["aws", "env", "ssh", "git"];

/// Tạo một mồi trong thư mục, không ghi bản kê. Ai giữ bản kê thì tự lo
/// giấu nó (vd vault cất trong vault.toml, file cũng được canh).
pub fn make_decoy(dir: &Path, kind: &str) -> Result<Decoy> {
    make_decoy_named(dir, kind, file_name(kind))
}

/// Như make_decoy nhưng tự chọn tên file (vd đặt đúng tên công cụ trộm hay tìm).
pub fn make_decoy_named(dir: &Path, kind: &str, name: &str) -> Result<Decoy> {
    let c = canary();
    let path = dir.join(name);
    fs::write(&path, body(kind, &c))?;
    // Quyền như bí mật thật, để trông đáng tin.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
    Ok(Decoy { path, canary: c, kind: kind.to_string() })
}

/// Đặt một bộ mồi vào thư mục. Ghi kèm bản kê .khien-decoys.json.
pub fn plant(dir: &Path, kinds: &[&str]) -> Result<Vec<Decoy>> {
    fs::create_dir_all(dir)?;
    let decoys = kinds.iter().map(|k| make_decoy(dir, k)).collect::<Result<Vec<_>>>()?;
    let manifest = dir.join(".khien-decoys.json");
    fs::write(&manifest, serde_json::to_vec_pretty(&decoys)?)?;
    fs::set_permissions(&manifest, fs::Permissions::from_mode(0o600))?;
    Ok(decoys)
}

pub fn load_manifest(dir: &Path) -> Result<Vec<Decoy>> {
    let data = fs::read(dir.join(".khien-decoys.json")).context("chưa có mồi trong thư mục này")?;
    Ok(serde_json::from_slice(&data)?)
}

#[derive(Debug, Clone, Serialize)]
pub struct Trip {
    pub decoy: PathBuf,
    pub kind: String,
    pub unix_ms: u128,
    pub process: Option<proc::ProcInfo>,
}

/// Theo dõi các mồi; gọi `on_trip` mỗi khi có tiến trình chạm vào.
/// Nếu `block` đúng và kernel hỗ trợ, chặn luôn thao tác mở (FAN_OPEN_PERM).
pub fn watch(decoys: &[Decoy], block: bool, mut on_trip: impl FnMut(Trip)) -> Result<()> {
    let fa = Fanotify::init(block)?;
    let mask = if block { libc::FAN_OPEN_PERM } else { libc::FAN_OPEN };
    let by_path: std::collections::HashMap<PathBuf, String> =
        decoys.iter().filter_map(|d| Some((d.path.canonicalize().ok()?, d.kind.to_string()))).collect();
    for d in decoys {
        fa.mark(libc::FAN_MARK_ADD, mask, &d.path)?;
    }
    let self_pid = std::process::id() as i32;
    loop {
        for ev in fa.read()? {
            let touched = ev.path();
            let is_decoy = touched
                .as_ref()
                .and_then(|p| p.canonicalize().ok())
                .map(|p| by_path.contains_key(&p))
                .unwrap_or(false);
            // Mình tự đọc mồi (vd lúc nạp bản kê) thì bỏ qua.
            let mine = ev.pid == self_pid;
            if block {
                // Cho tiến trình của mình qua, chặn kẻ khác.
                fa.respond(&ev, mine || !is_decoy)?;
            }
            if is_decoy && !mine {
                let kind = touched
                    .as_ref()
                    .and_then(|p| p.canonicalize().ok())
                    .and_then(|p| by_path.get(&p).cloned())
                    .unwrap_or_default();
                on_trip(Trip {
                    decoy: touched.unwrap_or_default(),
                    kind,
                    unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    process: proc::read(ev.pid),
                });
            }
            fan::close_event(&ev);
        }
    }
}

/// Theo dõi có giới hạn thời gian: trả về cú dính đầu tiên của tiến trình khác,
/// hoặc None nếu hết `timeout_ms`. Dùng cho kiểm thử/chấm điểm.
pub fn watch_once(decoys: &[Decoy], timeout_ms: i32) -> Result<Option<Trip>> {
    let fa = Fanotify::init_opts(false, true)?;
    let by_path: std::collections::HashMap<PathBuf, String> =
        decoys.iter().filter_map(|d| Some((d.path.canonicalize().ok()?, d.kind.clone()))).collect();
    for d in decoys {
        fa.mark(libc::FAN_MARK_ADD, libc::FAN_OPEN, &d.path)?;
    }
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
            let hit = canon.as_ref().and_then(|p| by_path.get(p).cloned());
            let mine = ev.pid == self_pid;
            fan::close_event(&ev);
            if let (Some(kind), false) = (hit, mine) {
                return Ok(Some(Trip {
                    decoy: touched.unwrap_or_default(),
                    kind,
                    unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
                    process: proc::read(ev.pid),
                }));
            }
        }
    }
}

pub fn print_trip(t: &Trip, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(t) {
            println!("{s}");
        }
        return;
    }
    let who = t
        .process
        .as_ref()
        .map(|p| format!("pid={} exe={} cmd={:?}", p.pid, p.exe.as_deref().unwrap_or("?"), p.cmdline))
        .unwrap_or_else(|| "tiến trình đã thoát".into());
    println!("[MỒI DÍNH] loại={} file={} {}", t.kind, t.decoy.display(), who);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plant_and_reload() {
        let dir = std::env::temp_dir().join(format!("khien-honey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let decoys = plant(&dir, KINDS).unwrap();
        assert_eq!(decoys.len(), KINDS.len());
        for d in &decoys {
            let content = fs::read_to_string(&d.path).unwrap();
            assert!(content.contains(&d.canary), "mồi phải chứa canary");
        }
        let reloaded = load_manifest(&dir).unwrap();
        assert_eq!(reloaded.len(), KINDS.len());
        assert_eq!(reloaded[0].canary, decoys[0].canary);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn canaries_unique() {
        let a = canary();
        let b = canary();
        assert_ne!(a, b);
    }
}
