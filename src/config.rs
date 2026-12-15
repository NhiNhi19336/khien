//! Cấu hình khien cho một máy: bật lớp nào, canh gì, ai được mở bí mật nào.
//! Một file TOML, thường ở /etc/khien/khien.toml. Mẫu: deploy/khien.toml.

use crate::{honeytoken, secretguard, tripwire};
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Config {
    /// Chỉ báo, không chặn hay diệt. Nên bật trong tuần đầu.
    pub dry_run: bool,
    /// In sự kiện dạng JSON một dòng (cho journald hoặc công cụ khác đọc).
    pub json: bool,
    /// Nơi khien ghi trạng thái chạy, để biết lần trước có bị dừng bất thường.
    pub state_dir: PathBuf,
    pub shield: ShieldCfg,
    pub execgate: ExecgateCfg,
    pub tripwire: TripwireCfg,
    pub secrets: SecretsCfg,
    pub baseline: Option<BaselineCfg>,
    pub patrol: PatrolCfg,
    pub notify: Option<NotifyCfg>,
    pub sshguard: Option<SshguardCfg>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            dry_run: false,
            json: false,
            state_dir: PathBuf::from("/var/lib/khien"),
            shield: ShieldCfg::default(),
            execgate: ExecgateCfg::default(),
            tripwire: TripwireCfg::default(),
            secrets: SecretsCfg::default(),
            baseline: None,
            patrol: PatrolCfg::default(),
            notify: None,
            sshguard: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ShieldCfg {
    pub enabled: bool,
    pub interval_ms: u64,
}

impl Default for ShieldCfg {
    fn default() -> Self {
        Self { enabled: true, interval_ms: 200 }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ExecgateCfg {
    /// Đường dẫn trên các mount cần canh exec, vd ["/", "/home"].
    pub mounts: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct TripwireCfg {
    pub enabled: bool,
    /// Tài khoản cần canh file khởi động trong thư mục nhà (.bashrc, ...).
    pub users: Vec<String>,
    /// Đường dẫn thêm; thư mục kết thúc bằng "/".
    pub extra: Vec<PathBuf>,
}

impl Default for TripwireCfg {
    fn default() -> Self {
        Self { enabled: true, users: vec!["root".into()], extra: Vec::new() }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SecretsCfg {
    pub kill_on_decoy: bool,
    pub protect: Vec<ProtectCfg>,
    pub decoy: Vec<DecoyCfg>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectCfg {
    pub name: String,
    pub paths: Vec<PathBuf>,
    #[serde(default)]
    pub allow: Vec<PathBuf>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecoyCfg {
    pub dir: PathBuf,
    /// aws | env | ssh | git: quyết định nội dung mồi.
    pub kind: String,
    /// Tên file; mặc định theo loại.
    #[serde(default)]
    pub name: Option<String>,
}

impl DecoyCfg {
    pub fn file(&self) -> &str {
        self.name.as_deref().unwrap_or_else(|| honeytoken::file_name(&self.kind))
    }

    pub fn path(&self) -> PathBuf {
        self.dir.join(self.file())
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct PatrolCfg {
    pub enabled: bool,
    pub interval_s: u64,
}

impl Default for PatrolCfg {
    fn default() -> Self {
        Self { enabled: true, interval_s: 900 }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyCfg {
    /// Lệnh nhận mỗi sự kiện (một dòng JSON) qua stdin; chạy thẳng, không qua shell.
    pub cmd: Vec<String>,
    #[serde(default = "default_max_per_hour")]
    pub max_per_hour: u32,
}

fn default_max_per_hour() -> u32 {
    30
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SshguardCfg {
    pub max_failures: usize,
    pub window_s: u64,
    /// Chặn bằng nftables. Mặc định chỉ báo: chặn nhầm là tự khóa mình ngoài cửa.
    pub block: bool,
    pub ban_s: u64,
    /// IP hay dải không bao giờ chặn, vd ["192.168.1.0/24"]. Máy mình (loopback) luôn được tha.
    pub allow: Vec<String>,
    /// Lệnh in log sshd liên tục, mỗi dòng một sự kiện.
    pub source: Vec<String>,
}

impl Default for SshguardCfg {
    fn default() -> Self {
        let source = ["journalctl", "-f", "-n", "0", "-o", "cat", "-t", "sshd", "-t", "sshd-session"];
        Self { max_failures: 5, window_s: 600, block: false, ban_s: 3600, allow: Vec::new(), source: source.map(String::from).to_vec() }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BaselineCfg {
    pub model: PathBuf,
    /// Chỉ xét các chương trình cha này (dịch vụ có hành vi ổn định).
    #[serde(default)]
    pub only: Vec<String>,
    #[serde(default = "default_mount")]
    pub mount: PathBuf,
    #[serde(default)]
    pub strict: bool,
    #[serde(default = "default_max_children")]
    pub max_children: usize,
}

fn default_mount() -> PathBuf {
    PathBuf::from("/")
}

fn default_max_children() -> usize {
    crate::baseline::DEFAULT_MAX_CHILDREN
}

impl Config {
    pub fn load(p: &Path) -> Result<Self> {
        let s = fs::read_to_string(crate::trust::checked(p)?).with_context(|| format!("đọc {}", p.display()))?;
        let c: Config = toml::from_str(&s).with_context(|| format!("cú pháp {}", p.display()))?;
        c.validate()?;
        Ok(c)
    }

    fn validate(&self) -> Result<()> {
        for d in &self.secrets.decoy {
            if !honeytoken::KINDS.contains(&d.kind.as_str()) {
                bail!("mồi loại '{}' không có; chọn một trong {:?}", d.kind, honeytoken::KINDS);
            }
        }
        if self.notify.as_ref().is_some_and(|n| n.cmd.is_empty()) {
            bail!("[notify] cmd trống");
        }
        if let Some(g) = &self.sshguard {
            if g.source.is_empty() || g.max_failures == 0 || g.window_s == 0 || g.ban_s == 0 {
                bail!("[sshguard] source trống, hoặc max_failures/window_s/ban_s bằng 0");
            }
            crate::sshguard::Allow::parse(&g.allow)?;
        }
        if self.patrol.interval_s == 0 {
            bail!("[patrol] interval_s phải lớn hơn 0");
        }
        for p in &self.secrets.protect {
            if p.paths.is_empty() {
                bail!("nhóm bí mật '{}' không có đường dẫn nào", p.name);
            }
        }
        Ok(())
    }

    /// Mọi đường dẫn tripwire canh: danh sách mặc định, file khởi động của
    /// từng tài khoản, và phần thêm.
    pub fn tripwire_paths(&self) -> Vec<PathBuf> {
        let mut v = tripwire::default_paths();
        for u in &self.tripwire.users {
            if let Some(home) = home_of(u) {
                v.extend(tripwire::user_paths(&home));
            }
        }
        v.extend(self.tripwire.extra.iter().cloned());
        let mut seen = std::collections::HashSet::new();
        v.retain(|p| seen.insert(p.clone()));
        v
    }

    pub fn secret_spec(&self) -> secretguard::Spec {
        secretguard::Spec {
            groups: self
                .secrets
                .protect
                .iter()
                .map(|p| secretguard::Group {
                    label: format!("bí mật '{}'", p.name),
                    paths: p.paths.clone(),
                    dir_ext: None,
                    allow: p.allow.clone(),
                })
                .collect(),
            decoys: self.secrets.decoy.iter().map(DecoyCfg::path).collect(),
            dry_run: self.dry_run,
            kill_on_decoy: self.secrets.kill_on_decoy,
        }
    }
}

/// Chuẩn bị máy theo cấu hình: đặt mồi còn thiếu, tạo thư mục trạng thái,
/// kiểm tra đường dẫn. Chạy lại được nhiều lần. Trả về các dòng báo cáo.
pub fn setup(c: &Config) -> Result<Vec<String>> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let mut out = Vec::new();
    fs::DirBuilder::new().recursive(true).mode(0o700).create(&c.state_dir)?;
    out.push(format!("thư mục trạng thái {}", c.state_dir.display()));
    for d in &c.secrets.decoy {
        let path = d.path();
        if let Ok(old) = fs::read_to_string(&path) {
            if old.contains("KHIEN-CANARY-") {
                out.push(format!("mồi đã có: {}", path.display()));
            } else {
                out.push(format!("BỎ QUA mồi {}: đã có file thật ở đó, không ghi đè", path.display()));
            }
            continue;
        }
        let created = !d.dir.exists();
        fs::DirBuilder::new().recursive(true).mode(0o700).create(&d.dir)?;
        honeytoken::make_decoy_named(&d.dir, &d.kind, d.file())?;
        // Mồi phải thuộc chủ thư mục nhà: file của root đặt trong nhà người
        // dùng thì kẻ đã chiếm tài khoản đó mở ra chỉ gặp "permission
        // denied" (kernel từ chối trước cả khi khien được hỏi), và trông lạ.
        let owner_of = if created { d.dir.parent().unwrap_or(&d.dir) } else { &d.dir };
        let m = fs::metadata(owner_of)?;
        let chown = |p: &Path| std::os::unix::fs::chown(p, Some(m.uid()), Some(m.gid()));
        chown(&path)?;
        if created {
            chown(&d.dir)?;
        }
        out.push(format!("đặt mồi {} ({}), chủ uid={}", path.display(), d.kind, m.uid()));
    }
    for g in &c.secrets.protect {
        for p in &g.paths {
            let state = if p.exists() { "có" } else { "CHƯA CÓ (được canh trong vòng vài giây sau khi xuất hiện)" };
            out.push(format!("bí mật '{}': {} — {}", g.name, p.display(), state));
        }
        for a in &g.allow {
            if !a.exists() {
                out.push(format!("CẢNH BÁO: chương trình được phép {} không tồn tại", a.display()));
            }
        }
    }
    let paths = c.tripwire_paths();
    let present = paths.iter().filter(|p| p.exists()).count();
    out.push(format!("tripwire: {} mục, {} đang tồn tại", paths.len(), present));
    if let Some(b) = &c.baseline {
        out.push(match crate::baseline::Model::load(&b.model) {
            Ok(m) => format!("baseline: mô hình {} ({} cha)", b.model.display(), m.pairs.len()),
            Err(_) => format!("CẢNH BÁO: chưa có mô hình baseline {}; chạy baseline learn trước", b.model.display()),
        });
    }
    Ok(out)
}

/// Thư mục nhà của một tài khoản, đọc từ /etc/passwd.
pub fn home_of(user: &str) -> Option<PathBuf> {
    let s = fs::read_to_string("/etc/passwd").ok()?;
    home_in(&s, user)
}

fn home_in(passwd: &str, user: &str) -> Option<PathBuf> {
    passwd.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        (f.len() >= 7 && f[0] == user).then(|| PathBuf::from(f[5]))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn example_config_parses() {
        let c: Config = toml::from_str(include_str!("../deploy/khien.toml")).unwrap();
        c.validate().unwrap();
        assert!(c.dry_run, "mẫu phải bắt đầu ở chế độ thử");
        assert!(!c.secret_spec().groups.is_empty());
    }

    #[test]
    fn defaults_and_unknown_fields() {
        let c: Config = toml::from_str("").unwrap();
        assert!(c.shield.enabled && c.tripwire.enabled && c.execgate.mounts.is_empty());
        assert!(toml::from_str::<Config>("dryrun = true").is_err(), "gõ sai tên khóa phải báo lỗi");
        let bad: Config = toml::from_str("[[secrets.decoy]]\ndir = \"/x\"\nkind = \"gpg\"").unwrap();
        assert!(bad.validate().is_err());
    }

    #[test]
    fn passwd_home() {
        let p = "root:x:0:0:root:/root:/bin/bash\nnhi:x:1000:1000::/home/nhi:/bin/bash\n";
        assert_eq!(home_in(p, "nhi"), Some(PathBuf::from("/home/nhi")));
        assert_eq!(home_in(p, "ai"), None);
    }
}
