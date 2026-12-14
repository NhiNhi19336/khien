//! Học thói quen của máy (baseline): ghi lại chương trình nào sinh ra
//! chương trình nào trong một thời gian bình thường, rồi báo khi có cặp
//! chưa từng thấy. Đây là phát hiện bất thường bằng đếm tần suất, không phải
//! AI: không có mô hình được huấn luyện trên mã độc, không đoán ý định.
//!
//! Ưu điểm so với luật: bắt được hành vi lạ mà chưa ai viết luật (vd web
//! server bỗng gọi một công cụ chưa có trong danh sách). Nhược điểm: cái gì
//! xảy ra lúc học thì được coi là bình thường — học trên máy đã bị nhiễm là
//! học luôn thói xấu.
//!
//! Chỉ báo những cha *dễ đoán*: lúc học sinh ít loại con. Shell, make, cargo
//! sinh đủ thứ, mọi con mới của chúng đều là tiếng ồn, nên bỏ qua.
//!
//! Nghe mọi lần exec bằng FAN_OPEN_EXEC_PERM và luôn cho phép: tiến trình bị
//! giữ lại một chút nên đọc được đúng danh tính, không lọt tiến trình ngắn
//! như cách quét /proc theo chu kỳ.

use crate::fan::{self, Fanotify, FAN_OPEN_EXEC_PERM};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Cha sinh nhiều loại con hơn mức này lúc học thì coi là "đa dạng", không báo.
/// 8 lấy từ thí nghiệm (lab/baseline-experiment.sh): ở 12, `sh` với 9 loại
/// con vẫn bị coi là dễ đoán và sinh báo nhầm.
pub const DEFAULT_MAX_CHILDREN: usize = 8;

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Model {
    pub version: u32,
    pub learned_unix: u64,
    pub learn_secs: u64,
    pub execs: u64,
    /// cha -> (con -> số lần)
    pub pairs: BTreeMap<String, BTreeMap<String, u64>>,
}

/// Vùng chứa file chạy. Đường dẫn đầy đủ quá chi tiết (build-script của
/// cargo có hash trong tên), chỉ tên file thì mất chỗ đáng ngờ như /tmp.
fn place(exe: &str) -> &'static str {
    const SYSTEM: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/"];
    if SYSTEM.iter().any(|p| exe.starts_with(p)) {
        "hệ thống"
    } else if ["/tmp/", "/var/tmp/", "/dev/shm/"].iter().any(|p| exe.starts_with(p)) {
        "tạm"
    } else if exe.starts_with("/home/") || exe.starts_with("/root/") {
        "nhà"
    } else if exe.starts_with("/memfd:") {
        "memfd"
    } else {
        "khác"
    }
}

/// Trình nạp động (ld-linux*.so*): kernel mở nó với cờ exec trong *mỗi* lần
/// chạy binary động, nên nó không phải một "con" riêng.
fn is_interpreter(name: &str) -> bool {
    name.starts_with("ld-") && name.contains(".so")
}

/// Chuẩn hóa tên để một chương trình không thành "mới" chỉ vì tên đổi theo
/// bản build hay theo gói:
/// - đuôi mã băm hex từ 8 ký tự (cargo: `khien-f6d44436e6c6b62a`) -> `khien-#`
/// - script cài gói của dpkg (`less.postinst`) -> `*.postinst`
fn normalize(name: &str) -> String {
    for s in [".preinst", ".postinst", ".prerm", ".postrm", ".config", ".triggers"] {
        if name.ends_with(s) && name.len() > s.len() {
            return format!("*{s}");
        }
    }
    if let Some((head, tail)) = name.rsplit_once('-') {
        if tail.len() >= 8 && tail.bytes().all(|b| b.is_ascii_hexdigit()) {
            return format!("{head}-#");
        }
    }
    name.to_owned()
}

/// "tên@vùng" của file sắp chạy; None với trình nạp động.
pub fn child_label(exe: &str) -> Option<String> {
    let name = exe.rsplit('/').next().unwrap_or(exe);
    (!is_interpreter(name)).then(|| format!("{}@{}", normalize(name), place(exe)))
}

#[derive(Debug, Clone, Serialize)]
pub struct Anomaly {
    pub parent: String,
    pub child: String,
    pub pid: i32,
    pub cmdline: String,
    /// Số loại con cha này có lúc học (0 = cha chưa từng thấy).
    pub known_children: usize,
}

/// Một lần exec quan sát được: (cha, con, pid).
type Exec = (String, String, i32);

/// Nghe mọi exec trên mount tới khi `stop` bật hoặc hết `secs`.
fn listen(mount: &Path, secs: Option<u64>, stop: &AtomicBool, mut on_exec: impl FnMut(Exec)) -> Result<()> {
    let fa = Fanotify::init(true)?;
    // Dấu theo cả hệ tập tin, không theo một mount: systemd (ProtectSystem,
    // PrivateTmp) chạy khien trong không gian mount riêng, và dấu trên mount
    // của riêng khien thì không thấy exec của tiến trình ngoài đó. Dấu hệ tập
    // tin bắt mọi exec trên hệ tập tin ấy, qua bất kỳ mount hay bind mount nào.
    fa.mark(libc::FAN_MARK_FILESYSTEM, FAN_OPEN_EXEC_PERM, mount)?;
    let me = std::process::id() as i32;
    let start = Instant::now();
    while !stop.load(Ordering::Relaxed) && secs.is_none_or(|s| start.elapsed().as_secs() < s) {
        if !fa.wait(200)? {
            continue;
        }
        for ev in fa.read()? {
            let child = ev.path().and_then(|p| child_label(&p.to_string_lossy()));
            // Lúc exec, tiến trình vẫn mang ảnh cũ: comm của nó chính là
            // chương trình đang sinh ra con.
            let parent = std::fs::read_to_string(format!("/proc/{}/comm", ev.pid))
                .map(|s| s.trim_end().to_owned())
                .unwrap_or_default();
            let _ = fa.respond(&ev, true);
            fan::close_event(&ev);
            if let (Some(c), false) = (child, ev.pid == me || parent.is_empty()) {
                on_exec((parent, c, ev.pid));
            }
        }
    }
    Ok(())
}

pub fn learn(mount: &Path, secs: u64, stop: &AtomicBool) -> Result<Model> {
    let mut m = Model { version: 1, learn_secs: secs, ..Default::default() };
    listen(mount, Some(secs), stop, |(p, c, _)| {
        *m.pairs.entry(p).or_default().entry(c).or_default() += 1;
        m.execs += 1;
    })?;
    m.learned_unix = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    Ok(m)
}

impl Model {
    pub fn load(p: &Path) -> Result<Self> {
        serde_json::from_slice(&std::fs::read(crate::trust::checked(p)?)?).context("mô hình baseline hỏng")
    }

    pub fn save(&self, p: &Path) -> Result<()> {
        Ok(std::fs::write(p, serde_json::to_vec_pretty(self)?)?)
    }

    /// Cặp (cha, con) có bất thường không. `strict`: cha chưa từng thấy lúc
    /// học cũng báo (nhạy hơn, ồn hơn khi máy chạy chương trình mới).
    pub fn judge(&self, parent: &str, child: &str, max_children: usize, strict: bool) -> Option<usize> {
        self.judge_scoped(parent, child, max_children, strict, &[])
    }

    /// Như `judge`, nhưng nếu `only` khác rỗng thì chỉ xét các cha trong đó —
    /// những dịch vụ người dùng khai là có hành vi hẹp. Với chúng, cha chưa
    /// từng exec gì lúc học nay bỗng exec cũng là bất thường (vd nginx bình
    /// thường không bao giờ sinh tiến trình con), và không áp ngưỡng đa dạng.
    pub fn judge_scoped(&self, parent: &str, child: &str, max_children: usize, strict: bool, only: &[String]) -> Option<usize> {
        if !only.is_empty() {
            if !only.iter().any(|o| o == parent) {
                return None;
            }
            return match self.pairs.get(parent) {
                Some(kids) if kids.contains_key(child) => None,
                Some(kids) => Some(kids.len()),
                None => Some(0),
            };
        }
        match self.pairs.get(parent) {
            Some(kids) if kids.contains_key(child) => None,
            Some(kids) if kids.len() > max_children => None,
            Some(kids) => Some(kids.len()),
            None if strict => Some(0),
            None => None,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub fn watch(
    mount: &Path,
    model: &Model,
    max_children: usize,
    strict: bool,
    only: &[String],
    secs: Option<u64>,
    stop: &AtomicBool,
    mut on_anomaly: impl FnMut(Anomaly),
) -> Result<()> {
    // Mỗi cặp lạ chỉ báo một lần cho đỡ ồn.
    let mut reported = std::collections::HashSet::new();
    listen(mount, secs, stop, |(p, c, pid)| {
        if let Some(known) = model.judge_scoped(&p, &c, max_children, strict, only) {
            if reported.insert((p.clone(), c.clone())) {
                let cmdline = crate::proc::read(pid).map(|x| x.cmdline).unwrap_or_default();
                on_anomaly(Anomaly { parent: p, child: c, pid, cmdline, known_children: known });
            }
        }
    })
}

pub fn print_anomaly(a: &Anomaly, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(a) {
            println!("{s}");
        }
        return;
    }
    let why = if a.known_children == 0 {
        "cha chưa từng thấy lúc học".to_string()
    } else {
        format!("cha này lúc học chỉ sinh {} loại con", a.known_children)
    };
    println!("[BẤT THƯỜNG] {} -> {} pid={} ({why})", a.parent, a.child, a.pid);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> Model {
        let mut m = Model::default();
        let mut add = |p: &str, c: &str| *m.pairs.entry(p.into()).or_default().entry(c.into()).or_default() += 1;
        add("backupd", "tar@hệ thống");
        add("backupd", "gzip@hệ thống");
        for i in 0..30 {
            add("bash", &format!("tool{i}@hệ thống"));
        }
        m
    }

    #[test]
    fn labels() {
        assert_eq!(child_label("/usr/bin/curl").unwrap(), "curl@hệ thống");
        assert_eq!(child_label("/tmp/x/payload").unwrap(), "payload@tạm");
        assert_eq!(child_label("/memfd:x (deleted)").unwrap(), "memfd:x (deleted)@memfd");
        assert!(child_label("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2").is_none());
        assert_eq!(child_label("/tmp/t/deps/khien-f6d44436e6c6b62a").unwrap(), "khien-#@tạm");
        assert_eq!(child_label("/var/lib/dpkg/info/less.postinst").unwrap(), "*.postinst@khác");
        // Tên có gạch nối bình thường không bị gộp.
        assert_eq!(child_label("/usr/bin/apt-get").unwrap(), "apt-get@hệ thống");
    }

    #[test]
    fn judgement() {
        let m = model();
        assert_eq!(m.judge("backupd", "tar@hệ thống", 12, false), None);
        assert_eq!(m.judge("backupd", "curl@hệ thống", 12, false), Some(2));
        // Cùng tên nhưng chạy từ /tmp là con khác.
        assert_eq!(m.judge("backupd", "tar@tạm", 12, false), Some(2));
        // Cha đa dạng: không báo.
        assert_eq!(m.judge("bash", "newtool@hệ thống", 12, false), None);
        // Cha lạ: chỉ báo ở chế độ strict.
        assert_eq!(m.judge("nginx", "sh@hệ thống", 12, false), None);
        assert_eq!(m.judge("nginx", "sh@hệ thống", 12, true), Some(0));
        // Chỉ canh dịch vụ khai báo: cha khác bỏ qua, dịch vụ chưa từng exec thì báo.
        let only = ["nginx".to_string(), "backupd".to_string()];
        assert_eq!(m.judge_scoped("bash", "x@tạm", 12, false, &only), None);
        assert_eq!(m.judge_scoped("nginx", "sh@hệ thống", 12, false, &only), Some(0));
        assert_eq!(m.judge_scoped("backupd", "tar@hệ thống", 12, false, &only), None);
        assert_eq!(m.judge_scoped("backupd", "sh@hệ thống", 12, false, &only), Some(2));
    }
}
