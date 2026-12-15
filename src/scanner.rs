//! Lớp quét file: hash, chữ ký byte, heuristic entropy. Kèm cách ly.

use crate::rules::{Heuristics, Severity, SignatureSet};
use anyhow::{Context, Result};
use memchr::memmem;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

/// Byte XOR khi cách ly, để file bị cách ly không chạy được và không bị
/// scanner khác bắt lại.
const QUARANTINE_XOR: u8 = 0xA5;

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub path: PathBuf,
    pub layer: &'static str,
    pub rule: String,
    pub severity: Severity,
    pub attack: Option<String>,
    pub detail: String,
    pub sha256: String,
}

#[derive(Debug, Default)]
pub struct Stats {
    pub files: u64,
    pub flagged: u64,
    pub skipped: u64,
    pub errors: u64,
}

struct CompiledSig {
    name: String,
    severity: Severity,
    attack: Option<String>,
    finders: Vec<memmem::Finder<'static>>,
    min: usize,
}

struct HashEntry {
    name: String,
    severity: Severity,
    attack: Option<String>,
}

pub struct Scanner {
    hashes: HashMap<String, HashEntry>,
    sigs: Vec<CompiledSig>,
    heur: Heuristics,
    self_exe: Option<PathBuf>,
}

impl Scanner {
    pub fn new(set: SignatureSet) -> Result<Self> {
        let hashes = set
            .hash
            .into_iter()
            .map(|h| (h.sha256.to_ascii_lowercase(), HashEntry { name: h.name, severity: h.severity, attack: h.attack }))
            .collect();
        let mut sigs = Vec::with_capacity(set.signature.len());
        for s in set.signature {
            let finders = s.patterns()?.into_iter().map(|p| memmem::Finder::new(&p).into_owned()).collect();
            sigs.push(CompiledSig { min: s.min_matches.unwrap_or(1), name: s.name, severity: s.severity, attack: s.attack, finders });
        }
        let self_exe = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok());
        Ok(Self { hashes, sigs, heur: set.heuristics, self_exe })
    }

    pub fn scan_bytes(&self, path: &Path, data: &[u8]) -> Vec<Finding> {
        let sha = hex(&Sha256::digest(data));
        let mut out = Vec::new();
        let mut push = |layer, rule: &str, severity, attack: &Option<String>, detail: String| {
            out.push(Finding {
                path: path.to_owned(),
                layer,
                rule: rule.to_owned(),
                severity,
                attack: attack.clone(),
                detail,
                sha256: sha.clone(),
            })
        };

        if let Some(h) = self.hashes.get(&sha) {
            push("hash", &h.name, h.severity, &h.attack, "sha256 khớp".into());
        }
        for s in &self.sigs {
            let hits = s.finders.iter().filter(|f| f.find(data).is_some()).count();
            if hits >= s.min {
                push("signature", &s.name, s.severity, &s.attack, format!("{hits}/{} mẫu khớp", s.finders.len()));
            }
        }
        if data.starts_with(b"\x7fELF") {
            // Chỉ đo segment thực thi. Đo toàn file thì section debug nén
            // (hợp lệ) và bảng dữ liệu lớn ở segment chỉ-đọc bị báo nhầm;
            // packer như UPX thì nhét payload nén vào chính segment thực thi.
            // ELF hỏng không đọc được bảng segment thì đo toàn file.
            let (e, scope) = match elf_exec_ranges(data) {
                Some(r) if r.iter().map(|x| x.len()).sum::<usize>() >= MIN_LOADED => {
                    (entropy_parts(r.iter().map(|x| &data[x.clone()])), "segment thực thi")
                }
                Some(_) => (0.0, ""),
                None => (entropy(data), "toàn file, header hỏng"),
            };
            if e >= self.heur.packed_elf_entropy {
                push(
                    "heuristic",
                    "packed-elf",
                    Severity::Medium,
                    &Some("T1027.002".into()),
                    format!("entropy {e:.2} bit/byte ({scope})"),
                );
            }
        }
        out
    }

    /// None nghĩa là file bị bỏ qua (quá lớn hoặc chính là khien).
    pub fn scan_file(&self, path: &Path) -> Result<Option<Vec<Finding>>> {
        let meta = fs::metadata(path).with_context(|| format!("không đọc được {}", path.display()))?;
        if meta.len() > self.heur.max_file_bytes || self.is_self(path) {
            return Ok(None);
        }
        let data = fs::read(path).with_context(|| format!("không đọc được {}", path.display()))?;
        Ok(Some(self.scan_bytes(path, &data)))
    }

    fn is_self(&self, path: &Path) -> bool {
        match (&self.self_exe, path.canonicalize()) {
            (Some(me), Ok(p)) => *me == p,
            _ => false,
        }
    }

    /// Duyệt cây thư mục, gọi `on_file` cho mỗi file có phát hiện.
    pub fn scan_tree(&self, root: &Path, mut on_file: impl FnMut(&Path, &[Finding])) -> Stats {
        let mut st = Stats::default();
        let walker = WalkDir::new(root).follow_links(false).into_iter().filter_entry(|e| {
            // Hệ tập tin ảo: đọc vào có thể treo hoặc vô nghĩa.
            !(e.file_type().is_dir() && ["/proc", "/sys", "/dev", "/run"].iter().any(|p| e.path() == Path::new(p)))
        });
        for entry in walker {
            let Ok(entry) = entry else {
                st.errors += 1;
                continue;
            };
            if !entry.file_type().is_file() {
                continue;
            }
            match self.scan_file(entry.path()) {
                Ok(Some(f)) => {
                    st.files += 1;
                    if !f.is_empty() {
                        st.flagged += 1;
                        on_file(entry.path(), &f);
                    }
                }
                Ok(None) => st.skipped += 1,
                Err(_) => st.errors += 1,
            }
        }
        st
    }
}

/// Entropy Shannon, đơn vị bit/byte, trong khoảng 0..=8.
pub fn entropy(data: &[u8]) -> f64 {
    entropy_parts(std::iter::once(data))
}

/// Entropy của nhiều đoạn gộp lại như một khối.
pub fn entropy_parts<'a>(parts: impl Iterator<Item = &'a [u8]>) -> f64 {
    let mut counts = [0u64; 256];
    let mut n = 0u64;
    for part in parts {
        for &b in part {
            counts[b as usize] += 1;
        }
        n += part.len() as u64;
    }
    if n == 0 {
        return 0.0;
    }
    let n = n as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| {
        let p = c as f64 / n;
        -p * p.log2()
    }).sum()
}

/// Dưới ngưỡng này code quá ít để entropy có nghĩa (vd file .debug tách
/// riêng, code là NOBITS). Không kết luận.
const MIN_LOADED: usize = 1024;

/// Các khoảng byte trong file thuộc segment PT_LOAD có cờ thực thi (PF_X),
/// đã gộp chỗ chồng nhau. None nếu header ELF không hợp lệ.
/// Hỗ trợ ELF32/64, little/big endian.
pub fn elf_exec_ranges(d: &[u8]) -> Option<Vec<std::ops::Range<usize>>> {
    let class = *d.get(4)?;
    let le = match *d.get(5)? {
        1 => true,
        2 => false,
        _ => return None,
    };
    let rd = |off: usize, len: usize| -> Option<u64> {
        let b = d.get(off..off.checked_add(len)?)?;
        let mut v = 0u64;
        for i in 0..len {
            let byte = if le { b[len - 1 - i] } else { b[i] };
            v = (v << 8) | byte as u64;
        }
        Some(v)
    };
    // e_phoff, e_phentsize, e_phnum; rồi vị trí p_flags, p_offset, p_filesz
    // trong một phdr, độ rộng trường, và kích thước phdr tối thiểu.
    let (phoff, phentsize, phnum, o_fl, o_off, o_sz, wsz, min_ent) = match class {
        1 => (rd(0x1C, 4)?, rd(0x2A, 2)?, rd(0x2C, 2)?, 24, 4, 16, 4, 32),
        2 => (rd(0x20, 8)?, rd(0x36, 2)?, rd(0x38, 2)?, 4, 8, 32, 8, 56),
        _ => return None,
    };
    if phnum == 0 || phentsize < min_ent {
        return None;
    }
    let mut ranges = Vec::new();
    for i in 0..phnum {
        let base = usize::try_from(phoff.checked_add(i.checked_mul(phentsize)?)?).ok()?;
        if rd(base, 4)? != 1 || rd(base + o_fl, 4)? & 1 == 0 {
            continue; // không phải PT_LOAD, hoặc không thực thi
        }
        let off = usize::try_from(rd(base + o_off, wsz)?).ok()?;
        let sz = usize::try_from(rd(base + o_sz, wsz)?).ok()?;
        let end = off.checked_add(sz)?.min(d.len());
        if off < end {
            ranges.push(off..end);
        }
    }
    ranges.sort_by_key(|r| r.start);
    let mut merged: Vec<std::ops::Range<usize>> = Vec::new();
    for r in ranges {
        match merged.last_mut() {
            Some(last) if r.start <= last.end => last.end = last.end.max(r.end),
            _ => merged.push(r),
        }
    }
    Some(merged)
}

pub(crate) fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

// ---------- cách ly ----------

#[derive(Serialize, serde::Deserialize)]
struct QuarantineMeta {
    original_path: PathBuf,
    sha256: String,
    rules: Vec<String>,
    mode: u32,
}

/// Chuyển file vào thư mục cách ly ở dạng đã XOR, xóa bản gốc.
pub fn quarantine(path: &Path, findings: &[Finding], dir: &Path) -> Result<PathBuf> {
    let data = fs::read(path)?;
    let sha = hex(&Sha256::digest(&data));
    let mode = fs::metadata(path)?.permissions().mode();
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;

    let dest = dir.join(format!("{sha}.bin"));
    let xored: Vec<u8> = data.iter().map(|b| b ^ QUARANTINE_XOR).collect();
    fs::write(&dest, xored)?;
    fs::set_permissions(&dest, fs::Permissions::from_mode(0o400))?;

    let meta = QuarantineMeta {
        original_path: path.canonicalize().unwrap_or_else(|_| path.to_owned()),
        sha256: sha.clone(),
        rules: findings.iter().map(|f| f.rule.clone()).collect(),
        mode,
    };
    fs::write(dir.join(format!("{sha}.json")), serde_json::to_vec_pretty(&meta)?)?;
    fs::remove_file(path)?;
    Ok(dest)
}

/// Trả file về chỗ cũ. Không ghi đè nếu chỗ cũ đã có file.
pub fn restore(sha: &str, dir: &Path) -> Result<PathBuf> {
    let meta_path = dir.join(format!("{sha}.json"));
    let meta: QuarantineMeta = serde_json::from_slice(&fs::read(&meta_path).context("không thấy mục cách ly")?)?;
    anyhow::ensure!(!meta.original_path.exists(), "{} đã tồn tại", meta.original_path.display());
    let bin = dir.join(format!("{sha}.bin"));
    let data: Vec<u8> = fs::read(&bin)?.iter().map(|b| b ^ QUARANTINE_XOR).collect();
    anyhow::ensure!(hex(&Sha256::digest(&data)) == meta.sha256, "file cách ly đã bị thay đổi");
    fs::write(&meta.original_path, &data)?;
    fs::set_permissions(&meta.original_path, fs::Permissions::from_mode(meta.mode & 0o7777))?;
    fs::set_permissions(&bin, fs::Permissions::from_mode(0o600))?;
    fs::remove_file(&bin)?;
    fs::remove_file(&meta_path)?;
    Ok(meta.original_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{rules, sim};

    fn scanner() -> Scanner {
        Scanner::new(rules::load_signatures(None).unwrap()).unwrap()
    }

    fn rules_hit(data: &[u8]) -> Vec<String> {
        scanner().scan_bytes(Path::new("x"), data).into_iter().map(|f| f.rule).collect()
    }

    #[test]
    fn elf_exec_ranges_real_binary() {
        let d = std::fs::read("/bin/ls").unwrap();
        let r = elf_exec_ranges(&d).expect("ls là ELF hợp lệ");
        let code: usize = r.iter().map(|x| x.len()).sum();
        assert!(code > MIN_LOADED && code < d.len());
        // Code thật không có entropy của dữ liệu nén.
        assert!(entropy_parts(r.iter().map(|x| &d[x.clone()])) < 7.0);
    }

    #[test]
    fn elf_exec_ranges_rejects_garbage() {
        assert!(elf_exec_ranges(b"\x7fELF").is_none());
        assert!(elf_exec_ranges(b"\x7fELF\x02\x01\x01\x00").is_none());
        let mut bad = vec![0u8; 64];
        bad[..6].copy_from_slice(b"\x7fELF\x09\x01");
        assert!(elf_exec_ranges(&bad).is_none());
    }

    #[test]
    fn entropy_bounds() {
        assert_eq!(entropy(&[]), 0.0);
        assert_eq!(entropy(&[7; 100]), 0.0);
        let all: Vec<u8> = (0..=255).collect();
        assert!((entropy(&all) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn detects_every_file_sample() {
        for t in sim::Technique::FILES {
            let data = sim::file_payload(*t);
            let hits = rules_hit(&data);
            let want = sim::spec(*t).expected_rule;
            match want {
                Some(rule) => assert!(hits.iter().any(|h| h == rule), "{t:?}: không bắt được, có {hits:?}"),
                None => assert!(hits.is_empty(), "{t:?}: báo nhầm {hits:?}"),
            }
        }
    }

    #[test]
    fn reverse_shell_needs_both_parts() {
        assert!(rules_hit(b"echo /dev/tcp/ is a bash feature").is_empty());
    }

    #[test]
    fn quarantine_roundtrip() {
        let dir = std::env::temp_dir().join(format!("khien-q-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let f = dir.join("sample.com");
        let payload = sim::file_payload(sim::Technique::Eicar);
        fs::write(&f, &payload).unwrap();
        let s = scanner();
        let findings = s.scan_file(&f).unwrap().unwrap();
        let qdir = dir.join("q");
        let dest = quarantine(&f, &findings, &qdir).unwrap();
        assert!(!f.exists());
        assert!(s.scan_file(&dest).unwrap().unwrap().is_empty(), "file cách ly vẫn bị bắt");
        let sha = dest.file_stem().unwrap().to_str().unwrap().to_owned();
        assert_eq!(restore(&sha, &qdir).unwrap(), f.canonicalize().unwrap());
        assert_eq!(fs::read(&f).unwrap(), payload);
        fs::remove_dir_all(&dir).unwrap();
    }
}
