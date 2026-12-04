//! Bộ nạp eBPF LSM (tham chiếu). Nạp exec_lsm.bpf.o, gắn vào hook
//! bprm_check_security, rồi tự kiểm: tiến trình tên "fakeweb" phải bị chặn
//! exec, tiến trình thường thì không.
//!
//! TRẠNG THÁI: biên dịch và parse được; nạp được trên host KHÔNG bật kernel
//! lockdown. Trên môi trường phát triển hiện tại (microVM, lockdown=integrity
//! ép từ cấu hình kernel), BPF_PROG_LOAD cho chương trình LSM trả EPERM —
//! lockdown chặn mọi chương trình BPF đọc bộ nhớ kernel. Đó là giới hạn môi
//! trường, không phải của chương trình. Lớp đã verify chạy thật là
//! `khien execgate` (fanotify), không cần nạp code vào kernel.

use aya::{programs::Lsm, Btf, Ebpf};
use std::ffi::CString;

fn try_exec_as(comm: Option<&str>) -> i32 {
    // Fork con: (tuỳ chọn) đổi comm rồi execve(/bin/true). Trả errno nếu bị chặn.
    match unsafe { libc::fork() } {
        0 => {
            if let Some(c) = comm {
                let n = CString::new(c).unwrap();
                unsafe { libc::prctl(libc::PR_SET_NAME, n.as_ptr() as libc::c_ulong, 0, 0, 0) };
            }
            let path = CString::new("/bin/true").unwrap();
            let argv = [path.as_ptr(), std::ptr::null()];
            unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
            // Tới đây nghĩa là execve lỗi.
            unsafe { libc::_exit(std::io::Error::last_os_error().raw_os_error().unwrap_or(1)) };
        }
        pid if pid > 0 => {
            let mut st = 0;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { -1 }
        }
        _ => -2,
    }
}

fn main() -> anyhow::Result<()> {
    // Nâng memlock lên vô hạn (kernel cũ dùng rlimit cho bộ nhớ BPF).
    let rl = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rl) };
    // Đọc từ file (Vec căn lề đúng); include_bytes! cho mảng căn lề 1, parser
    // ELF sẽ từ chối.
    let data = std::fs::read("exec_lsm.bpf.o")?;
    let mut bpf = Ebpf::load(&data)?;
    let btf = Btf::from_sys_fs()?;
    let prog: &mut Lsm = bpf.program_mut("khien_bprm").expect("prog").try_into()?;
    prog.load("bprm_check_security", &btf)?;
    prog.attach()?;
    println!("eBPF LSM đã gắn vào bprm_check_security");

    let normal = try_exec_as(None);
    let as_web = try_exec_as(Some("fakeweb"));
    println!("exec thường (comm bình thường): exit={normal}  (0 = chạy được)");
    println!("exec khi comm=fakeweb:          exit={as_web}  ({} = EPERM bị chặn)", libc::EPERM);
    let ok = normal == 0 && as_web == libc::EPERM;
    println!("\n{}", if ok { "ĐẠT: kernel chặn đúng exec của tiến trình bị cấm" } else { "CHƯA ĐẠT" });
    std::process::exit(if ok { 0 } else { 1 });
}
