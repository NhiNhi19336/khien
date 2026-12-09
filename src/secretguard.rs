//! Canh file bí mật có sẵn trên máy (khóa SSH, file token...) và mồi nhử.
//!
//! Mỗi nhóm bí mật có danh sách chương trình được mở. Ai khác mở là bị chặn
//! ngay ở lúc mở (FAN_OPEN_PERM), kèm đủ danh tính. Mồi thì không ai được mở.
//! Kho khóa của khien (vault) cũng dùng lớp này.
//!
//! Giới hạn cần biết: chương trình được phép vẫn *dùng* được bí mật theo
//! cách của nó (ssh vẫn ký được bằng khóa SSH). Lớp này chống lấy cắp file,
//! không chống lạm dụng chương trình được phép.

use crate::fan::{self, Fanotify};
use crate::proc;
use anyhow::Result;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Một nhóm bí mật cùng danh sách chương trình được mở.
#[derive(Debug, Clone)]
pub struct Group {
    /// Nhãn khi báo, vd "khóa" hay "khóa ssh".
    pub label: String,
    /// File, hoặc thư mục (mọi file ngay trong nó).
    pub paths: Vec<PathBuf>,
    /// Với thư mục: chỉ canh file có đuôi này (None = mọi file).
    pub dir_ext: Option<String>,
    /// Đường dẫn exe được mở. Chính khien luôn được.
    pub allow: Vec<PathBuf>,
}

#[derive(Debug, Clone, Default)]
pub struct Spec {
    pub groups: Vec<Group>,
    pub decoys: Vec<PathBuf>,
    pub dry_run: bool,
    /// Diệt tiến trình chạm vào mồi. Mồi không có lý do hợp lệ để đọc.
    pub kill_on_decoy: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Access {
    pub path: PathBuf,
    /// "mồi" hoặc nhãn của nhóm
    pub target: String,
    pub denied: bool,
    pub process: Option<proc::ProcInfo>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Target {
    Decoy,
    Group(usize),
}

/// Biến môi trường nạp mã lạ vào tiến trình. Chương trình được phép mà chạy
/// với chúng thì coi như không được phép: kẻ tấn công dùng chúng để chạy mã
/// của mình bên trong một exe hợp lệ.
const LOADER_ENV: &[&[u8]] = &[b"LD_PRELOAD=", b"LD_LIBRARY_PATH=", b"LD_AUDIT="];

pub fn has_loader_env(pid: i32) -> bool {
    match fs::read(format!("/proc/{pid}/environ")) {
        Ok(env) => env.split(|&b| b == 0).any(|kv| LOADER_ENV.iter().any(|p| kv.starts_with(p))),
        // Không đọc được thì không tin.
        Err(_) => true,
    }
}

type InodeKey = (u64, u64);

fn inode_of_fd(fd: i32) -> Option<InodeKey> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev, st.st_ino))
}

fn inode_of(p: &Path) -> Option<InodeKey> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

fn canon(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

struct Index {
    decoys: HashSet<PathBuf>,
    files: HashMap<PathBuf, usize>,
    dirs: HashMap<PathBuf, (usize, Option<String>)>,
}

impl Index {
    fn new(spec: &Spec) -> Self {
        let mut ix = Index { decoys: spec.decoys.iter().map(|p| canon(p)).collect(), files: HashMap::new(), dirs: HashMap::new() };
        for (i, g) in spec.groups.iter().enumerate() {
            for p in &g.paths {
                let c = canon(p);
                if c.is_dir() {
                    ix.dirs.insert(c, (i, g.dir_ext.clone()));
                } else {
                    ix.files.insert(c, i);
                }
            }
        }
        ix
    }

    fn classify(&self, p: &Path) -> Option<Target> {
        if self.decoys.contains(p) {
            return Some(Target::Decoy);
        }
        if let Some(&i) = self.files.get(p) {
            return Some(Target::Group(i));
        }
        let (i, ext) = self.dirs.get(p.parent()?)?;
        match ext {
            Some(e) if p.extension().is_none_or(|x| x != e.as_str()) => None,
            _ => Some(Target::Group(*i)),
        }
    }

    /// Mọi file cụ thể đang cần canh (gồm file trong thư mục).
    fn files_now(&self) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = self.decoys.iter().chain(self.files.keys()).cloned().collect();
        for d in self.dirs.keys() {
            if let Ok(rd) = fs::read_dir(d) {
                v.extend(rd.filter_map(|e| Some(e.ok()?.path())).filter(|p| self.classify(p).is_some()));
            }
        }
        v
    }
}

/// Đánh dấu inode từng file. Dấu trên inode đi theo file dù nó bị đổi tên,
/// dời chỗ hay có thêm hardlink — canh theo thư mục thì lọt cả ba (đã thử:
/// đọc qua hardlink ở /tmp không sinh sự kiện trên thư mục gốc).
fn mark_inodes(fa: &Fanotify, ix: &Index) -> HashMap<InodeKey, Target> {
    let mut map = HashMap::new();
    for f in ix.files_now() {
        let Some(t) = ix.classify(&f) else { continue };
        if let (Some(ino), Ok(())) = (inode_of(&f), fa.mark(libc::FAN_MARK_ADD, libc::FAN_OPEN_PERM, &f)) {
            map.insert(ino, t);
        }
    }
    map
}

/// Canh tới khi `stop` bật. FAN_OPEN_PERM giữ tiến trình đang mở file lại
/// tới khi khien trả lời, nên luôn biết đủ danh tính và chặn được ngay.
pub fn guard(spec: &Spec, stop: &AtomicBool, mut on_access: impl FnMut(&Access)) -> Result<()> {
    let ix = Index::new(spec);
    let me = std::env::current_exe().and_then(|p| p.canonicalize()).ok();
    let allow: Vec<HashSet<PathBuf>> = spec
        .groups
        .iter()
        .map(|g| g.allow.iter().filter_map(|p| p.canonicalize().ok()).chain(me.clone()).collect())
        .collect();
    let fa = Fanotify::init(true)?;
    // Dấu thư mục: bắt file mới tạo sau khi guard chạy (vd khóa mới trong kho).
    for d in ix.dirs.keys() {
        fa.mark(libc::FAN_MARK_ADD, libc::FAN_OPEN_PERM | libc::FAN_EVENT_ON_CHILD, d)?;
    }
    let mut inodes = mark_inodes(&fa, &ix);
    let self_pid = std::process::id() as i32;
    let mut last_scan = Instant::now();
    while !stop.load(Ordering::Relaxed) {
        // File bị thay bằng inode mới (ssh-keygen tạo lại khóa, sed -i...)
        // thì dấu cũ mất tác dụng; quét lại định kỳ để gắn dấu lên inode mới.
        if last_scan.elapsed() > Duration::from_secs(5) {
            inodes = mark_inodes(&fa, &ix);
            last_scan = Instant::now();
        }
        if !fa.wait(200)? {
            continue;
        }
        for ev in fa.read()? {
            let path = ev.path().unwrap_or_default();
            // Phân loại theo inode trước, đường dẫn sau (file mới chưa có
            // trong bảng inode thì nhận qua đường dẫn, rồi đánh dấu thêm).
            let target = match inode_of_fd(ev.fd).and_then(|i| inodes.get(&i).copied()) {
                Some(t) => Some(t),
                None => {
                    let t = ix.classify(&path);
                    if t.is_some() {
                        inodes = mark_inodes(&fa, &ix);
                    }
                    t
                }
            };
            let mut process = None;
            let deny = match target {
                None => false,
                Some(_) if ev.pid == self_pid => false,
                Some(Target::Decoy) => true,
                Some(Target::Group(i)) => {
                    process = proc::read(ev.pid);
                    let exe = process.as_ref().and_then(|p| p.exe.as_ref()).map(PathBuf::from);
                    !exe.is_some_and(|e| allow[i].contains(&e)) || has_loader_env(ev.pid)
                }
            };
            if deny && process.is_none() {
                process = proc::read(ev.pid);
            }
            // Trả lời trước, rồi mới báo: tiến trình đang bị giữ lại.
            let _ = fa.respond(&ev, !deny || spec.dry_run);
            fan::close_event(&ev);
            if deny {
                let decoy = target == Some(Target::Decoy);
                if decoy && spec.kill_on_decoy && !spec.dry_run {
                    unsafe { libc::kill(ev.pid, libc::SIGKILL) };
                }
                let label = match target {
                    Some(Target::Group(i)) => spec.groups[i].label.clone(),
                    _ => "mồi".into(),
                };
                on_access(&Access { path, target: label, denied: !spec.dry_run, process });
            }
        }
    }
    Ok(())
}

pub fn print_access(a: &Access, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(a) {
            println!("{s}");
        }
        return;
    }
    let who = a
        .process
        .as_ref()
        .map(|p| format!("pid={} exe={} parent={} cmd={:?}", p.pid, p.exe.as_deref().unwrap_or("?"), p.parent_comm, p.cmdline))
        .unwrap_or_else(|| "?".into());
    let verdict = if a.denied { "CHẶN" } else { "SẼ CHẶN" };
    println!("[{verdict}] đọc {} {} bởi {who}", a.target, a.path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_files_dirs_decoys() {
        let d = std::env::temp_dir().join(format!("khien-sg-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("keys")).unwrap();
        for f in ["keys/a.sec", "keys/a.pub", "id", "bait"] {
            fs::write(d.join(f), "x").unwrap();
        }
        let d = d.canonicalize().unwrap();
        let spec = Spec {
            groups: vec![
                Group { label: "khóa".into(), paths: vec![d.join("keys")], dir_ext: Some("sec".into()), allow: vec![] },
                Group { label: "khóa ssh".into(), paths: vec![d.join("id")], dir_ext: None, allow: vec![] },
            ],
            decoys: vec![d.join("bait")],
            ..Default::default()
        };
        let ix = Index::new(&spec);
        assert_eq!(ix.classify(&d.join("keys/a.sec")), Some(Target::Group(0)));
        assert_eq!(ix.classify(&d.join("keys/b.sec")), Some(Target::Group(0)), "khóa mới trong thư mục");
        assert_eq!(ix.classify(&d.join("keys/a.pub")), None);
        assert_eq!(ix.classify(&d.join("id")), Some(Target::Group(1)));
        assert_eq!(ix.classify(&d.join("bait")), Some(Target::Decoy));
        assert_eq!(ix.classify(&d.join("other")), None);
        assert_eq!(ix.files_now().len(), 3);
        let _ = fs::remove_dir_all(&d);
    }
}
