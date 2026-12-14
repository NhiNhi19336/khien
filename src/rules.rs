//! Nạp và kiểm tra luật từ TOML.

use crate::proc::ProcInfo;
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{fmt, fs, path::Path};

pub const DEFAULT_SIGNATURES: &str = include_str!("../rules/signatures.toml");
pub const DEFAULT_SHIELDS: &str = include_str!("../rules/shields.toml");

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Alert,
    Kill,
}

// ---------- luật quét file ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureSet {
    #[serde(default)]
    pub heuristics: Heuristics,
    #[serde(default)]
    pub hash: Vec<HashRule>,
    #[serde(default)]
    pub signature: Vec<SignatureRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Heuristics {
    pub packed_elf_entropy: f64,
    pub max_file_bytes: u64,
}

impl Default for Heuristics {
    fn default() -> Self {
        Self { packed_elf_entropy: 7.2, max_file_bytes: 64 * 1024 * 1024 }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HashRule {
    pub name: String,
    pub sha256: String,
    pub severity: Severity,
    #[serde(default)]
    pub attack: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignatureRule {
    pub name: String,
    pub severity: Severity,
    #[serde(default)]
    pub attack: Option<String>,
    #[serde(default)]
    pub strings: Vec<String>,
    #[serde(default)]
    pub hex: Vec<String>,
    /// Số mẫu tối thiểu phải khớp. Mặc định 1.
    #[serde(default)]
    pub min_matches: Option<usize>,
}

impl SignatureRule {
    /// Mọi mẫu của luật ở dạng byte.
    pub fn patterns(&self) -> Result<Vec<Vec<u8>>> {
        let mut out: Vec<Vec<u8>> = self.strings.iter().map(|s| s.as_bytes().to_vec()).collect();
        for h in &self.hex {
            out.push(parse_hex(h).with_context(|| format!("luật {}", self.name))?);
        }
        Ok(out)
    }
}

impl SignatureSet {
    fn validate(&self) -> Result<()> {
        for h in &self.hash {
            ensure!(
                h.sha256.len() == 64 && h.sha256.chars().all(|c| c.is_ascii_hexdigit()),
                "luật hash {}: sha256 phải là 64 ký tự hex",
                h.name
            );
        }
        for s in &self.signature {
            let n = s.patterns()?.len();
            ensure!(n > 0, "luật {}: không có mẫu nào", s.name);
            let min = s.min_matches.unwrap_or(1);
            ensure!((1..=n).contains(&min), "luật {}: min_matches phải trong 1..={n}", s.name);
        }
        Ok(())
    }
}

// ---------- khiên hành vi ----------

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldSet {
    #[serde(default)]
    pub shield: Vec<ShieldRule>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShieldRule {
    pub name: String,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub attack: Option<String>,
    pub severity: Severity,
    pub action: Action,
    #[serde(default)]
    pub parent_comm: Vec<String>,
    #[serde(default)]
    pub exe_name: Vec<String>,
    #[serde(default)]
    pub exe_prefix: Vec<String>,
    #[serde(default)]
    pub exclude_exe_prefix: Vec<String>,
    /// Bỏ qua nếu tiến trình cha có comm này. comm do tiến trình tự đặt được
    /// (prctl), nên chỉ dùng để giảm tiếng ồn ở luật alert, không dùng ở
    /// luật kill: kẻ tấn công đổi tên cha là né được.
    #[serde(default)]
    pub exclude_parent_comm: Vec<String>,
    /// Một trong các đời cha (tới proc::ANCESTOR_DEPTH) có comm này.
    #[serde(default)]
    pub ancestor_comm: Vec<String>,
    #[serde(default)]
    pub exe_deleted: Option<bool>,
    /// File chạy có bit setuid/setgid.
    #[serde(default)]
    pub exe_setid: Option<bool>,
    #[serde(default)]
    pub cmdline_contains: Vec<String>,
}

impl ShieldRule {
    fn has_condition(&self) -> bool {
        !self.parent_comm.is_empty()
            || !self.ancestor_comm.is_empty()
            || !self.exe_name.is_empty()
            || !self.exe_prefix.is_empty()
            || self.exe_deleted.is_some()
            || self.exe_setid.is_some()
            || !self.cmdline_contains.is_empty()
    }

    /// Mọi điều kiện đã ghi phải cùng đúng.
    pub fn matches(&self, p: &ProcInfo) -> bool {
        let exe = p.exe.as_deref().unwrap_or("");
        if self.exclude_exe_prefix.iter().any(|x| exe.starts_with(x.as_str())) {
            return false;
        }
        if self.exclude_parent_comm.contains(&p.parent_comm) {
            return false;
        }
        if !self.parent_comm.is_empty() && !self.parent_comm.contains(&p.parent_comm) {
            return false;
        }
        if !self.ancestor_comm.is_empty() && !p.ancestors.iter().any(|a| self.ancestor_comm.contains(a)) {
            return false;
        }
        if !self.exe_name.is_empty() {
            match p.exe_name() {
                Some(name) if self.exe_name.iter().any(|n| n == name) => {}
                _ => return false,
            }
        }
        if !self.exe_prefix.is_empty() && !self.exe_prefix.iter().any(|x| exe.starts_with(x.as_str())) {
            return false;
        }
        if let Some(want) = self.exe_deleted {
            if p.exe.is_none() || p.exe_deleted != want {
                return false;
            }
        }
        if self.exe_setid.is_some_and(|want| p.exe_setid != want) {
            return false;
        }
        if !self.cmdline_contains.is_empty()
            && !self.cmdline_contains.iter().any(|s| p.cmdline.contains(s.as_str()))
        {
            return false;
        }
        true
    }
}

impl ShieldSet {
    fn validate(&self) -> Result<()> {
        for r in &self.shield {
            ensure!(r.has_condition(), "khiên {}: cần ít nhất một điều kiện", r.name);
            ensure!(
                r.exclude_parent_comm.is_empty() || r.action != Action::Kill,
                "khiên {}: exclude_parent_comm né được bằng đổi tên, không dùng cho action=kill",
                r.name
            );
        }
        Ok(())
    }
}

// ---------- nạp ----------

fn read_or_default(path: Option<&Path>, default: &str) -> Result<String> {
    match path {
        Some(p) => fs::read_to_string(crate::trust::checked(p)?).with_context(|| format!("không đọc được {}", p.display())),
        None => Ok(default.to_owned()),
    }
}

pub fn load_signatures(path: Option<&Path>) -> Result<SignatureSet> {
    let text = read_or_default(path, DEFAULT_SIGNATURES)?;
    let set: SignatureSet = toml::from_str(&text).context("luật quét file sai cú pháp")?;
    set.validate()?;
    Ok(set)
}

pub fn load_shields(path: Option<&Path>) -> Result<Vec<ShieldRule>> {
    let text = read_or_default(path, DEFAULT_SHIELDS)?;
    let set: ShieldSet = toml::from_str(&text).context("luật khiên sai cú pháp")?;
    set.validate()?;
    Ok(set.shield)
}

/// "de ad be ef" hoặc "deadbeef" thành byte.
pub fn parse_hex(s: &str) -> Result<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.is_ascii() || !clean.len().is_multiple_of(2) {
        bail!("chuỗi hex không hợp lệ: {s}");
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).with_context(|| format!("chuỗi hex không hợp lệ: {s}")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc(parent: &str, exe: &str, deleted: bool, cmd: &str) -> ProcInfo {
        ProcInfo {
            pid: 1,
            ppid: 0,
            comm: String::new(),
            exe: Some(exe.into()),
            exe_deleted: deleted,
            exe_setid: false,
            cmdline: cmd.into(),
            parent_comm: parent.into(),
            ancestors: vec![parent.into(), "bash".into()],
        }
    }

    fn rule(name: &str) -> ShieldRule {
        load_shields(None).unwrap().into_iter().find(|r| r.name == name).unwrap()
    }

    #[test]
    fn default_rules_load() {
        let s = load_signatures(None).unwrap();
        assert!(!s.signature.is_empty() && !s.hash.is_empty());
        assert!(!load_shields(None).unwrap().is_empty());
    }

    #[test]
    fn build_tool_in_tmp_is_not_noise() {
        let r = rule("exec-from-temp");
        let bs = "/tmp/x/target/release/build/foo/build-script-build";
        assert!(!r.matches(&proc("cargo", bs, false, bs)));
        assert!(r.matches(&proc("bash", "/tmp/dropper", false, "/tmp/dropper")));
    }

    #[test]
    fn kill_rule_cannot_use_parent_exclusion() {
        let toml = r#"
            [[shield]]
            name = "x"
            severity = "high"
            action = "kill"
            exe_prefix = ["/tmp/"]
            exclude_parent_comm = ["cargo"]
        "#;
        let set: ShieldSet = toml::from_str(toml).unwrap();
        assert!(set.validate().is_err());
    }

    #[test]
    fn web_descendant_shell() {
        let r = rule("web-descendant-shell");
        let mut p = proc("awk", "/usr/bin/sh", false, "sh -c id");
        assert!(!r.matches(&p));
        p.ancestors = vec!["awk".into(), "nginx".into(), "systemd".into()];
        assert!(r.matches(&p));
        let esc = rule("web-server-shell-escape");
        assert!(esc.matches(&proc("nginx", "/usr/bin/awk", false, "awk")));
        assert!(!esc.matches(&proc("bash", "/usr/bin/awk", false, "awk")));
    }

    #[test]
    fn hex_parsing() {
        assert_eq!(parse_hex("de ad BE ef").unwrap(), vec![0xde, 0xad, 0xbe, 0xef]);
        assert!(parse_hex("abc").is_err());
        assert!(parse_hex("zz").is_err());
    }

    #[test]
    fn web_shell_rule() {
        let r = rule("web-server-spawns-shell");
        assert!(r.matches(&proc("nginx", "/usr/bin/dash", false, "sh -c id")));
        assert!(!r.matches(&proc("nginx", "/usr/bin/python3", false, "")));
        assert!(!r.matches(&proc("cron", "/usr/bin/dash", false, "")));
    }

    #[test]
    fn memfd_rule_respects_allowlist() {
        let r = rule("memfd-exec");
        assert!(r.matches(&proc("x", "/memfd:ghost", true, "")));
        assert!(!r.matches(&proc("x", "/memfd:runc_cloned:/proc/self/exe", true, "")));
    }

    #[test]
    fn deleted_rule_skips_memfd() {
        let r = rule("deleted-binary-running");
        assert!(r.matches(&proc("x", "/usr/sbin/sshd", true, "")));
        assert!(!r.matches(&proc("x", "/memfd:ghost", true, "")));
        assert!(!r.matches(&proc("x", "/usr/sbin/sshd", false, "")));
    }

    #[test]
    fn new_exec_shields() {
        let dl = rule("web-server-downloads");
        assert!(dl.matches(&proc("nginx", "/usr/bin/curl", false, "curl http://x/p")));
        assert!(!dl.matches(&proc("bash", "/usr/bin/curl", false, "")));

        let it = rule("web-server-interpreter");
        assert!(it.matches(&proc("apache2", "/usr/bin/python3", false, "")));
        // php-fpm chạy php là bình thường, không được báo.
        assert!(!it.matches(&proc("php-fpm", "/usr/bin/python3", false, "")));

        let tun = rule("tunneling-tool-from-web");
        assert!(tun.matches(&proc("caddy", "/bin/nc", false, "nc -e")));

        let km = rule("kernel-module-load");
        assert!(km.matches(&proc("bash", "/usr/sbin/insmod", false, "insmod x.ko")));
        assert!(!km.matches(&proc("bash", "/usr/bin/ls", false, "")));
    }

    #[test]
    fn all_default_shields_have_valid_attack() {
        // Mọi khiên nên gắn một mã ATT&CK để chấm điểm đối chiếu được.
        for r in load_shields(None).unwrap() {
            assert!(r.attack.is_some(), "khiên {} thiếu mã ATT&CK", r.name);
        }
    }

    #[test]
    fn rule_without_condition_rejected() {
        let bad = "[[shield]]\nname='x'\nseverity='low'\naction='alert'\n";
        let set: ShieldSet = toml::from_str(bad).unwrap();
        assert!(set.validate().is_err());
    }
}
