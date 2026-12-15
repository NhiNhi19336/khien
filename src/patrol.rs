//! Tuần tra: chụp những chỗ kẻ xâm nhập hay để lại dấu (cổng đang nghe, file
//! SUID, tài khoản, nhóm quản trị, khóa SSH, cron, unit systemd, ld.so.preload,
//! module kernel), so với lần chụp trước, báo chỗ mới, mất, đổi. Chỉ đọc.

use anyhow::{Context, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use walkdir::WalkDir;

pub type Snapshot = BTreeMap<String, String>;

#[derive(Debug, PartialEq, Serialize)]
pub struct Change {
    pub kind: &'static str,
    pub item: String,
    pub detail: String,
}

const SNAP: &str = "patrol.json";
// (thư mục, độ sâu). Không quét cả /usr: máy nhiều bộ công cụ có hàng triệu
// file, một vòng tuần tra mất cả phút và đầy bộ nhớ đệm của dịch vụ.
const SUID_DIRS: &[(&str, usize)] = &[
    ("/usr/bin", 1), ("/usr/sbin", 1), ("/bin", 1), ("/sbin", 1), ("/usr/lib", 3), ("/usr/libexec", 3),
    ("/usr/local", 3), ("/opt", 3), ("/tmp", 4), ("/var/tmp", 4), ("/dev/shm", 4),
];
const FILE_DIRS: &[&str] = &[
    "/etc/crontab", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
    "/var/spool/cron", "/etc/systemd/system", "/etc/ld.so.preload", "/etc/rc.local", "/etc/sudoers", "/etc/sudoers.d",
];
// Thành viên các nhóm này có quyền ngang root.
const ADMIN_GROUPS: &[&str] = &["root", "sudo", "wheel", "admin", "docker"];

fn short_hash(b: &[u8]) -> String {
    crate::scanner::hex(&Sha256::digest(b))[..12].to_owned()
}

pub fn snapshot() -> Snapshot {
    let mut s = Snapshot::new();
    ports(&mut s);
    accounts(&mut s);
    for &(root, depth) in SUID_DIRS {
        // Không đi theo symlink và không sang hệ tập tin khác (/bin thường trỏ về /usr/bin).
        for e in WalkDir::new(root).max_depth(depth).follow_root_links(false).same_file_system(true).into_iter().flatten() {
            if let Ok(m) = e.metadata() {
                if m.is_file() && crate::proc::is_setid(&m) {
                    s.insert(format!("suid {}", e.path().display()), format!("{:o} uid={} {}B", m.mode() & 0o7777, m.uid(), m.len()));
                }
            }
        }
    }
    for root in FILE_DIRS {
        for e in WalkDir::new(root).max_depth(3).into_iter().flatten() {
            let p = e.path();
            let v = if e.path_is_symlink() {
                fs::read_link(p).map(|t| format!("-> {}", t.display())).unwrap_or_default()
            } else if e.file_type().is_file() {
                fs::read(p).map(|d| short_hash(&d)).unwrap_or_else(|_| "không đọc được".into())
            } else {
                continue;
            };
            s.insert(format!("tệp {}", p.display()), v);
        }
    }
    for m in fs::read_to_string("/proc/modules").unwrap_or_default().lines() {
        if let Some(name) = m.split_whitespace().next() {
            s.insert(format!("module {name}"), String::new());
        }
    }
    s
}

/// inode socket -> chương trình đang giữ nó.
fn socket_owners() -> HashMap<u64, BTreeSet<String>> {
    let mut map: HashMap<u64, BTreeSet<String>> = HashMap::new();
    for pid in crate::proc::list_pids() {
        let Some(exe) = crate::proc::read(pid).and_then(|p| p.exe) else { continue };
        for fd in fs::read_dir(format!("/proc/{pid}/fd")).into_iter().flatten().flatten() {
            let link = fs::read_link(fd.path()).unwrap_or_default();
            if let Some(ino) = link.to_str().and_then(|l| l.strip_prefix("socket:[")).and_then(|l| l.strip_suffix(']')) {
                if let Ok(ino) = ino.parse() {
                    map.entry(ino).or_default().insert(exe.clone());
                }
            }
        }
    }
    map
}

fn ports(s: &mut Snapshot) {
    let owners = socket_owners();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let table = fs::read_to_string(format!("/proc/net/{proto}")).unwrap_or_default();
        for line in table.lines().skip(1) {
            if let Some((key, ino)) = listening(proto, line) {
                let who = owners.get(&ino).map(|v| v.iter().cloned().collect::<Vec<_>>().join(",")).unwrap_or_default();
                s.insert(key, who);
            }
        }
    }
}

/// Một dòng /proc/net/*: socket đang nghe thì trả về (khóa, inode).
fn listening(proto: &str, line: &str) -> Option<(String, u64)> {
    let f: Vec<&str> = line.split_whitespace().collect();
    let (local, remote, st, ino) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(9)?.parse().ok()?);
    let listen = if proto.starts_with("tcp") { *st == "0A" } else { remote.trim_start_matches(['0', ':']).is_empty() };
    if !listen {
        return None;
    }
    let (addr, port) = local.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    // 0100007F là 127.0.0.1 viết theo thứ tự byte của kernel.
    let lo = addr.ends_with("7F") && addr.len() == 8 || addr == "00000000000000000000000001000000";
    Some((format!("cổng {proto} {port}{}", if lo { " (chỉ máy này)" } else { "" }), ino))
}

fn accounts(s: &mut Snapshot) {
    for l in fs::read_to_string("/etc/passwd").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        let [name, _, uid, _, _, home, shell] = f[..] else { continue };
        s.insert(format!("tài khoản {name}"), format!("uid={uid} shell={shell}"));
        for k in fs::read_to_string(Path::new(home).join(".ssh/authorized_keys")).unwrap_or_default().lines() {
            let k = k.trim();
            if !k.is_empty() && !k.starts_with('#') {
                let comment = k.split_whitespace().nth(2).unwrap_or("");
                s.insert(format!("khóa ssh {name} {}", short_hash(k.as_bytes())), comment.to_owned());
            }
        }
    }
    for l in fs::read_to_string("/etc/group").unwrap_or_default().lines() {
        let f: Vec<&str> = l.split(':').collect();
        if let [name, _, _, members] = f[..] {
            if ADMIN_GROUPS.contains(&name) {
                s.insert(format!("nhóm {name}"), members.to_owned());
            }
        }
    }
}

pub fn diff(old: &Snapshot, new: &Snapshot) -> Vec<Change> {
    let mut out = Vec::new();
    for (k, v) in new {
        match old.get(k) {
            None => out.push(Change { kind: "mới", item: k.clone(), detail: v.clone() }),
            Some(o) if o != v => out.push(Change { kind: "đổi", item: k.clone(), detail: format!("{o} -> {v}") }),
            _ => {}
        }
    }
    for (k, v) in old {
        if !new.contains_key(k) {
            out.push(Change { kind: "mất", item: k.clone(), detail: v.clone() });
        }
    }
    out
}

/// Chụp, so với lần trước lưu trong `dir`; `save` thì lưu lần này làm mốc.
/// Lần đầu chưa có mốc thì trả về None.
pub fn check(dir: &Path, save: bool) -> Result<Option<Vec<Change>>> {
    compare(dir, snapshot(), save)
}

fn compare(dir: &Path, new: Snapshot, save: bool) -> Result<Option<Vec<Change>>> {
    let f = dir.join(SNAP);
    let out = if f.exists() {
        // Ai sửa được mốc là giấu được dấu vết, nên mốc cũng phải qua kiểm quyền.
        match serde_json::from_slice(&fs::read(crate::trust::checked(&f)?)?) {
            Ok(old) => Some(diff(&old, &new)),
            Err(_) => Some(vec![Change { kind: "hỏng", item: "mốc tuần tra".into(), detail: "không đọc được mốc cũ, lập mốc mới".into() }]),
        }
    } else {
        None
    };
    if !save {
        return Ok(out);
    }
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    let tmp = dir.join(format!("{SNAP}.tmp"));
    fs::write(&tmp, serde_json::to_vec(&new)?).with_context(|| format!("ghi {}", tmp.display()))?;
    fs::rename(&tmp, &f)?;
    Ok(out)
}

pub fn print_change(c: &Change) {
    println!("[TUẦN TRA] {} {}: {}", c.kind, c.item, c.detail);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_listening_sockets() {
        let tcp = "   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1234 1";
        assert_eq!(listening("tcp", tcp), Some(("cổng tcp 22".into(), 1234)));
        let lo = "   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 99 1";
        assert_eq!(listening("tcp", lo).unwrap().0, "cổng tcp 3306 (chỉ máy này)");
        let est = "   2: 0100007F:0CEA 0100007F:A000 01 00000000:00000000 00:00000000 00000000     0        0 98 1";
        assert_eq!(listening("tcp", est), None);
        let udp = "  3: 00000000:0035 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 77 2";
        assert_eq!(listening("udp", udp).unwrap().0, "cổng udp 53");
    }

    #[test]
    fn diff_reports_new_gone_changed() {
        let old: Snapshot = [("a".into(), "1".into()), ("b".into(), "1".into())].into();
        let new: Snapshot = [("a".into(), "2".into()), ("c".into(), "1".into())].into();
        let kinds: Vec<_> = diff(&old, &new).into_iter().map(|c| (c.kind, c.item)).collect();
        assert_eq!(kinds, [("đổi", "a".into()), ("mới", "c".into()), ("mất", "b".into())]);
    }

    #[test]
    fn baseline_then_diff_then_corrupt() {
        let dir = std::env::temp_dir().join(format!("khien-patrol-{}", std::process::id()));
        let snap = |v: &str| Snapshot::from([("tài khoản x".to_string(), v.to_string())]);
        assert!(compare(&dir, snap("uid=1000"), true).unwrap().is_none());
        assert_eq!(compare(&dir, snap("uid=0"), false).unwrap().unwrap().len(), 1);
        let c = compare(&dir, snap("uid=0"), true).unwrap().unwrap();
        assert_eq!((c[0].kind, c[0].detail.as_str()), ("đổi", "uid=1000 -> uid=0"));
        std::fs::write(dir.join(SNAP), "rác").unwrap();
        assert_eq!(compare(&dir, snap("uid=0"), true).unwrap().unwrap()[0].kind, "hỏng");
        assert!(compare(&dir, snap("uid=0"), true).unwrap().unwrap().is_empty());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn real_snapshot_sees_this_machine() {
        let s = snapshot();
        assert!(s.contains_key("tài khoản root"), "{} mục", s.len());
    }
}
