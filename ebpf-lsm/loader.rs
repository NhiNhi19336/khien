//! Bộ nạp eBPF LSM của khien. Nạp exec_lsm.bpf.o, ghi pid của chính nó (và
//! các pid truyền bằng --protect) vào map `protected`, gắn bốn hook, rồi tự
//! kiểm bằng tiến trình con (con không nằm trong map, dù chạy bằng root):
//!   1. exec thường chạy được; exec khi comm=fakeweb bị chặn
//!   2. con gửi tín hiệu cho bộ nạp: bị chặn
//!   3. con đọc /proc/<bộ nạp>/environ: bị chặn
//!   4. con gọi bpf(): bị chặn
//!   5. đối chứng: con gửi tín hiệu cho một tiến trình thường: được
//!
//! `--hold` giữ bộ nạp chạy sau khi kiểm, để thử `kill -9` từ shell.
//! Cần kernel bật BPF LSM (lsm=...,bpf) và không bật lockdown.

use aya::{maps::HashMap, programs::Lsm, Btf, Ebpf};
use std::ffi::CString;

/// Chạy `f` trong tiến trình con, trả mã thoát của con.
fn in_child(f: impl FnOnce() -> i32) -> i32 {
    match unsafe { libc::fork() } {
        0 => unsafe { libc::_exit(f()) },
        pid if pid > 0 => {
            let mut st = 0;
            unsafe { libc::waitpid(pid, &mut st, 0) };
            if libc::WIFEXITED(st) { libc::WEXITSTATUS(st) } else { 255 }
        }
        _ => 254,
    }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(1)
}

/// 0 nếu thành công, errno nếu bị từ chối.
fn exec_as(comm: Option<&str>) -> i32 {
    in_child(|| {
        if let Some(c) = comm {
            let n = CString::new(c).unwrap();
            unsafe { libc::prctl(libc::PR_SET_NAME, n.as_ptr() as libc::c_ulong, 0, 0, 0) };
        }
        let path = CString::new("/bin/true").unwrap();
        let argv = [path.as_ptr(), std::ptr::null()];
        unsafe { libc::execv(path.as_ptr(), argv.as_ptr()) };
        errno()
    })
}

fn kill_from_child(target: i32) -> i32 {
    in_child(|| if unsafe { libc::kill(target, libc::SIGUSR1) } == 0 { 0 } else { errno() })
}

fn read_environ_from_child(target: i32) -> i32 {
    in_child(|| match std::fs::read(format!("/proc/{target}/environ")) {
        Ok(_) => 0,
        Err(e) => e.raw_os_error().unwrap_or(1),
    })
}

fn bpf_from_child() -> i32 {
    in_child(|| {
        let attr = [0u8; 128];
        // BPF_PROG_GET_NEXT_ID = 11: lệnh vô hại, chỉ để xem bpf() có bị chặn.
        let r = unsafe { libc::syscall(libc::SYS_bpf, 11, attr.as_ptr(), attr.len()) };
        if r >= 0 || errno() == libc::ENOENT { 0 } else { errno() }
    })
}

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let hold = args.iter().any(|a| a == "--hold");
    let extra: Vec<u32> = args.windows(2).filter(|w| w[0] == "--protect").filter_map(|w| w[1].parse().ok()).collect();
    let obj = args.iter().skip(1).find(|a| a.ends_with(".o")).cloned().unwrap_or_else(|| "exec_lsm.bpf.o".into());

    let rl = libc::rlimit { rlim_cur: libc::RLIM_INFINITY, rlim_max: libc::RLIM_INFINITY };
    unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rl) };
    // SIGUSR1 bị bỏ qua: nếu tín hiệu lọt, bộ nạp không chết, phép thử vẫn thấy kill() trả 0.
    unsafe { libc::signal(libc::SIGUSR1, libc::SIG_IGN) };

    let data = std::fs::read(&obj)?;
    let mut bpf = Ebpf::load(&data)?;
    let btf = Btf::from_sys_fs()?;
    let me = std::process::id();
    {
        let mut m: HashMap<_, u32, u32> = HashMap::try_from(bpf.map_mut("protected").expect("map"))?;
        for pid in std::iter::once(me).chain(extra.iter().copied()) {
            m.insert(pid, 1, 0)?;
        }
    }
    // Hook bpf gắn sau cùng: từ lúc đó chỉ tiến trình trong map gọi được bpf().
    for (prog, hook) in [
        ("khien_bprm", "bprm_check_security"),
        ("khien_kill", "task_kill"),
        ("khien_ptrace", "ptrace_access_check"),
        ("khien_bpf", "bpf"),
    ] {
        let p: &mut Lsm = bpf.program_mut(prog).expect(prog).try_into()?;
        p.load(hook, &btf)?;
        p.attach()?;
    }
    println!("eBPF LSM đã gắn 4 hook; bảo vệ pid {me}{}", if extra.is_empty() { String::new() } else { format!(" và {extra:?}") });

    let eperm = libc::EPERM;
    let me_i = me as i32;
    let other = unsafe { libc::fork() };
    if other == 0 {
        loop {
            unsafe { libc::pause() };
        }
    }
    let checks = [
        ("exec thường", exec_as(None), 0),
        ("exec khi comm=fakeweb", exec_as(Some("fakeweb")), eperm),
        ("con gửi tín hiệu cho khien", kill_from_child(me_i), eperm),
        ("con đọc /proc/khien/environ", read_environ_from_child(me_i), -1),
        ("con gọi bpf()", bpf_from_child(), eperm),
        ("đối chứng: con gửi tín hiệu cho tiến trình thường", kill_from_child(other), 0),
    ];
    unsafe {
        libc::kill(other, libc::SIGKILL);
        libc::waitpid(other, std::ptr::null_mut(), 0);
    }
    let mut ok = true;
    for (name, got, want) in checks {
        // want = -1: chỉ cần bị từ chối, errno nào cũng được (proc trả EACCES).
        let pass = if want == -1 { got != 0 } else { got == want };
        ok &= pass;
        println!("{} {name}: {}", if pass { "ĐẠT " } else { "TRƯỢT" }, if got == 0 { "được".into() } else { format!("bị từ chối (errno {got})") });
    }
    println!("{}", if ok { "TẤT CẢ ĐẠT" } else { "CÓ MỤC TRƯỢT" });
    if hold {
        println!("giữ chạy, pid {me}");
        loop {
            unsafe { libc::pause() };
        }
    }
    std::process::exit(if ok { 0 } else { 1 });
}
