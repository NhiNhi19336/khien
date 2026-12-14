//! Mô phỏng tấn công vô hại để kiểm thử khien.
//!
//! Không mẫu nào gây hại: file mẫu không bao giờ được chạy, tiến trình mẫu
//! chỉ chạy `sleep`, địa chỉ mạng trỏ về 127.0.0.1 và không có kết nối nào
//! được mở. Chuỗi nhạy cảm được lưu ở dạng XOR để file chạy của khien không
//! tự khớp luật của chính nó.

use anyhow::{bail, Context, Result};
use clap::ValueEnum;
use std::ffi::CString;
use std::fs::{self, File};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus};
use std::time::Duration;

const LAB_MARKER: &str = ".khien-lab";
const KEY: u8 = 0x5A;

// Chuỗi kiểm thử EICAR.
const EICAR: &[u8] = &[
    0x02, 0x6f, 0x15, 0x7b, 0x0a, 0x7f, 0x1a, 0x1b, 0x0a, 0x01, 0x6e, 0x06, 0x0a, 0x00, 0x02, 0x6f, 0x6e, 0x72,
    0x0a, 0x04, 0x73, 0x6d, 0x19, 0x19, 0x73, 0x6d, 0x27, 0x7e, 0x1f, 0x13, 0x19, 0x1b, 0x08, 0x77, 0x09, 0x0e,
    0x1b, 0x14, 0x1e, 0x1b, 0x08, 0x1e, 0x77, 0x1b, 0x14, 0x0e, 0x13, 0x0c, 0x13, 0x08, 0x0f, 0x09, 0x77, 0x0e,
    0x1f, 0x09, 0x0e, 0x77, 0x1c, 0x13, 0x16, 0x1f, 0x7b, 0x7e, 0x12, 0x71, 0x12, 0x70,
];
// Dòng reverse shell về 127.0.0.1:4444.
const REVSHELL: &[u8] = &[
    0x38, 0x3b, 0x29, 0x32, 0x7a, 0x77, 0x33, 0x7a, 0x64, 0x7c, 0x7a, 0x75, 0x3e, 0x3f, 0x2c, 0x75, 0x2e, 0x39,
    0x2a, 0x75, 0x6b, 0x68, 0x6d, 0x74, 0x6a, 0x74, 0x6a, 0x74, 0x6b, 0x75, 0x6e, 0x6e, 0x6e, 0x6e, 0x7a, 0x6a,
    0x64, 0x7c, 0x6b,
];
// Tiền tố giao thức stratum.
const STRATUM: &[u8] = &[0x29, 0x2e, 0x28, 0x3b, 0x2e, 0x2f, 0x37, 0x71, 0x2e, 0x39, 0x2a, 0x60, 0x75, 0x75];
// Đường dẫn /dev/tcp về 127.0.0.1 cổng 9.
const DEVTCP_LOCAL: &[u8] = &[
    0x75, 0x3e, 0x3f, 0x2c, 0x75, 0x2e, 0x39, 0x2a, 0x75, 0x6b, 0x68, 0x6d, 0x74, 0x6a, 0x74, 0x6a, 0x74, 0x6b,
    0x75, 0x63,
];

const FAKEWEB_FLAG: &str = "__fakeweb";
const UNPACK_FLAG: &str = "__unpack";
const SLEEP_FLAG: &str = "__sleep";

/// Phải gọi ở dòng đầu của MỌI nhị phân. Nếu tiến trình được sinh ra với cờ
/// `__fakeweb`, nó chạy vai web server mẫu rồi thoát — không bao giờ rơi
/// xuống logic chính. Nhờ đó mẫu web-shell dùng được từ bất kỳ nhị phân nào
/// (kể cả khien-bench) mà không gọi đệ quy lại chính nó.
pub fn intercept_subprocess() {
    let args: Vec<String> = std::env::args().collect();
    if let Some(pos) = args.iter().position(|a| a == FAKEWEB_FLAG) {
        let secs = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(2);
        fakeweb(secs);
    }
    if let Some(pos) = args.iter().position(|a| a == UNPACK_FLAG) {
        let secs = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(2);
        self_unpack(secs);
    }
    if let Some(pos) = args.iter().position(|a| a == SLEEP_FLAG) {
        let secs = args.get(pos + 1).and_then(|s| s.parse().ok()).unwrap_or(2);
        std::thread::sleep(std::time::Duration::from_secs(secs));
        std::process::exit(0);
    }
}

/// Mẫu "tự giải nén": trên đĩa chỉ có chuỗi đã XOR (scanner quét file không
/// thấy gì), nhưng khi chạy nó giải mã ra bộ nhớ và giữ ở đó. Chỉ lớp
/// detonation soi bộ nhớ mới bắt được. Không làm gì hại: giải mã xong rồi ngủ.
fn self_unpack(secs: u64) -> ! {
    // volatile + black_box để trình biên dịch không tối ưu mất vùng nhớ này.
    let decoded = reveal(EICAR);
    let leaked: &'static [u8] = Box::leak(decoded.into_boxed_slice());
    std::hint::black_box(leaked.as_ptr());
    std::thread::sleep(Duration::from_secs(secs));
    std::hint::black_box(leaked[0]);
    std::process::exit(0);
}

pub fn unpack_flag() -> &'static str {
    UNPACK_FLAG
}

fn reveal(b: &[u8]) -> Vec<u8> {
    b.iter().map(|x| x ^ KEY).collect()
}

fn reveal_str(b: &[u8]) -> String {
    String::from_utf8(reveal(b)).expect("hằng số ASCII")
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Technique {
    // lớp file
    Eicar,
    Dropper,
    Miner,
    Packed,
    BenignText,
    BenignElf,
    // lớp hành vi
    WebShell,
    Fileless,
    RevshellCmd,
    TmpExec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Layer {
    File,
    Process,
}

pub struct Spec {
    pub label: &'static str,
    pub attack: &'static str,
    pub layer: Layer,
    /// None: mẫu sạch, phát hiện nào cũng là báo nhầm.
    pub expected_rule: Option<&'static str>,
    /// Khiên phải diệt được tiến trình.
    pub must_block: bool,
}

impl Technique {
    pub const FILES: &'static [Technique] = &[
        Technique::Eicar,
        Technique::Dropper,
        Technique::Miner,
        Technique::Packed,
        Technique::BenignText,
        Technique::BenignElf,
    ];
    pub const PROCESSES: &'static [Technique] =
        &[Technique::WebShell, Technique::Fileless, Technique::RevshellCmd, Technique::TmpExec];
}

pub fn spec(t: Technique) -> Spec {
    use Layer::*;
    let s = |label, attack, layer, expected_rule, must_block| Spec { label, attack, layer, expected_rule, must_block };
    match t {
        Technique::Eicar => s("file thử EICAR", "-", File, Some("eicar-test-file"), false),
        Technique::Dropper => s("script reverse shell", "T1059.004", File, Some("reverse-shell-bash-devtcp"), false),
        Technique::Miner => s("cấu hình đào coin", "T1496", File, Some("cryptominer-stratum"), false),
        Technique::Packed => s("ELF bị nén/mã hóa", "T1027.002", File, Some("packed-elf"), false),
        Technique::BenignText => s("văn bản sạch", "-", File, None, false),
        Technique::BenignElf => s("ELF sạch (ls)", "-", File, None, false),
        Technique::WebShell => s("web server sinh shell", "T1505.003", Process, Some("web-server-spawns-shell"), true),
        Technique::Fileless => s("chạy từ memfd", "T1620", Process, Some("memfd-exec"), true),
        Technique::RevshellCmd => s("lệnh reverse shell", "T1059.004", Process, Some("reverse-shell-cmdline"), true),
        Technique::TmpExec => s("chạy file trong /tmp", "T1105", Process, Some("exec-from-temp"), false),
    }
}

// ---------- lớp file ----------

/// Nội dung file mẫu. Hàm thuần, dùng chung cho kiểm thử đơn vị.
pub fn file_payload(t: Technique) -> Vec<u8> {
    match t {
        Technique::Eicar => reveal(EICAR),
        Technique::Dropper => {
            let mut v = b"#!/bin/sh\n# mau lab cua khien, khong bao gio duoc chay\n".to_vec();
            v.extend(reveal(REVSHELL));
            v.push(b'\n');
            v
        }
        Technique::Miner => format!(
            "{{\"url\": \"{}pool.example.invalid:3333\", \"user\": \"lab\"}}\n",
            reveal_str(STRATUM)
        )
        .into_bytes(),
        Technique::Packed => {
            // Đầu ELF rồi 256 KiB byte giả ngẫu nhiên (xorshift), entropy gần 8.
            let mut v = b"\x7fELF\x02\x01\x01\x00".to_vec();
            v.resize(64, 0);
            let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
            for _ in 0..(256 * 1024 / 8) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                v.extend_from_slice(&x.to_le_bytes());
            }
            v
        }
        Technique::BenignText => b"Ghi chu hop: chot lich kiem thu khien vao thu Sau.\n".to_vec(),
        Technique::BenignElf => fs::read("/bin/ls").unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn file_name(t: Technique) -> &'static str {
    match t {
        Technique::Eicar => "eicar.com",
        Technique::Dropper => "dropper.sh",
        Technique::Miner => "miner.json",
        Technique::Packed => "packed.bin",
        Technique::BenignText => "notes.txt",
        Technique::BenignElf => "ls-copy",
        _ => "unused",
    }
}

pub fn write_file(t: Technique, lab: &Path) -> Result<PathBuf> {
    let path = lab.join(file_name(t));
    fs::write(&path, file_payload(t))?;
    // Không cấp quyền chạy cho mẫu nào.
    fs::set_permissions(&path, fs::Permissions::from_mode(0o644))?;
    Ok(path)
}

// ---------- lớp hành vi ----------

/// Mẫu tiến trình là bản sao của chính nhị phân đang chạy, gọi với cờ
/// `__sleep`. Không chép `/bin/sleep`: trên máy dùng coreutils dạng một nhị
/// phân nhiều lệnh (uutils), bản sao mang tên khác sẽ từ chối chạy.
fn payload_bin() -> Result<std::path::PathBuf> {
    std::env::current_exe().context("không tìm thấy nhị phân đang chạy")
}

pub fn spawn(t: Technique, lab: &Path, secs: u64) -> Result<Child> {
    let secs_s = secs.to_string();
    let child = match t {
        Technique::WebShell => Command::new(std::env::current_exe()?).args([FAKEWEB_FLAG, &secs_s]).spawn()?,
        Technique::Fileless => spawn_memfd(&secs_s)?,
        Technique::RevshellCmd => {
            // Chuỗi /dev/tcp chỉ nằm trong chú thích shell; không có kết nối nào.
            let script = format!("sleep {secs}; true # {}", reveal_str(DEVTCP_LOCAL));
            Command::new("/bin/sh").args(["-c", &script]).spawn()?
        }
        Technique::TmpExec => {
            let dst = lab.join("sleeper");
            fs::copy(payload_bin()?, &dst)?;
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))?;
            Command::new(&dst).args([SLEEP_FLAG, &secs_s]).spawn()?
        }
        _ => bail!("{t:?} không phải mẫu tiến trình"),
    };
    Ok(child)
}

/// Nạp mẫu vào memfd rồi chạy từ đó: tiến trình không có file trên đĩa.
fn spawn_memfd(secs: &str) -> Result<Child> {
    let bin = fs::read(payload_bin()?)?;
    let name = CString::new("ghost").expect("không có byte 0");
    let fd = unsafe { libc::memfd_create(name.as_ptr(), 0) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error()).context("memfd_create");
    }
    let mut rw = unsafe { File::from_raw_fd(fd) };
    rw.write_all(&bin)?;
    // exec từ một fd đang mở ghi sẽ lỗi ETXTBSY, nên mở lại chỉ đọc.
    let ro = File::open(format!("/proc/self/fd/{fd}"))?;
    drop(rw);
    let ro_fd = ro.as_raw_fd();
    // File::open đặt CLOEXEC; bỏ cờ để tiến trình con thấy fd này.
    if unsafe { libc::fcntl(ro_fd, libc::F_SETFD, 0) } < 0 {
        return Err(std::io::Error::last_os_error()).context("fcntl");
    }
    let child = Command::new(format!("/proc/self/fd/{ro_fd}")).args([SLEEP_FLAG, secs]).spawn();
    drop(ro);
    Ok(child?)
}

/// Tiến trình đóng vai web server bị khai thác: đổi tên thành `fakeweb` rồi
/// sinh shell. Thoát với mã 137 nếu shell bị diệt.
pub fn fakeweb(secs: u64) -> ! {
    let name = CString::new("fakeweb").expect("không có byte 0");
    unsafe { libc::prctl(libc::PR_SET_NAME, name.as_ptr() as libc::c_ulong, 0, 0, 0) };
    // Cho phép trỏ shell vào một bản nằm trên mount được execgate canh, để thử
    // cổng chặn exec. Mặc định /bin/sh cho lớp polling.
    let shell = std::env::var("KHIEN_FAKEWEB_SHELL").unwrap_or_else(|_| "/bin/sh".into());
    // "; true" để shell không exec thẳng sang sleep.
    let status = Command::new(&shell).args(["-c", &format!("sleep {secs}; true")]).status();
    match status {
        Ok(s) if was_killed(s) => std::process::exit(137),
        // execve bị cổng chặn trả về EPERM -> spawn lỗi -> mã 126 quy ước "bị chặn".
        Err(ref e) if e.raw_os_error() == Some(libc::EPERM) => std::process::exit(126),
        Ok(s) => std::process::exit(s.code().unwrap_or(1)),
        Err(_) => std::process::exit(2),
    }
}

pub fn was_killed(s: ExitStatus) -> bool {
    s.signal() == Some(libc::SIGKILL) || s.code() == Some(137)
}

// ---------- thư mục lab ----------

/// Tạo thư mục lab. Chỉ dọn thư mục có dấu của khien để không xóa nhầm.
pub fn prepare_lab(lab: &Path) -> Result<()> {
    if lab.exists() {
        let has_marker = lab.join(LAB_MARKER).exists();
        let empty = fs::read_dir(lab)?.next().is_none();
        if !has_marker && !empty {
            bail!("{} đã có dữ liệu và không phải thư mục lab của khien", lab.display());
        }
        if has_marker {
            fs::remove_dir_all(lab)?;
        }
    }
    fs::create_dir_all(lab)?;
    fs::write(lab.join(LAB_MARKER), "thư mục lab của khien, có thể xóa\n")?;
    Ok(())
}

/// Chạy mẫu lẻ, dùng khi khien shield chạy ở chỗ khác (container blue team).
pub fn run_cli(techniques: &[Technique], lab: &Path, secs: u64) -> Result<()> {
    prepare_lab(lab)?;
    let list: Vec<Technique> = if techniques.is_empty() {
        Technique::FILES.iter().chain(Technique::PROCESSES).copied().collect()
    } else {
        techniques.to_vec()
    };
    for t in list {
        let sp = spec(t);
        match sp.layer {
            Layer::File => println!("{:<22} ghi {}", sp.label, write_file(t, lab)?.display()),
            Layer::Process => {
                let mut c = spawn(t, lab, secs)?;
                let pid = c.id();
                let st = c.wait()?;
                let verdict = if was_killed(st) { "bị diệt" } else { "chạy hết" };
                println!("{:<22} pid {pid}: {verdict}", sp.label);
            }
        }
    }
    Ok(())
}
