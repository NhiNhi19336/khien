//! Tiến trình giám sát: chạy nhiều lớp khien cùng lúc và tự khởi động lại
//! worker nào gặp lỗi. Đây là "tường thành" — nhiều khiên đứng chung.
//!
//! Về độ bền: mỗi vòng lặp worker bắt lỗi rồi thử lại sau một nhịp. Bền ở cấp
//! tiến trình (bị kill, máy khởi động lại) là việc của systemd với
//! Restart=always; xem khien.service. Không hứa "bất tử" — hứa tự phục hồi.

use crate::rules::ShieldRule;
use crate::shield::Shield;
use crate::tripwire;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

/// Chạy một worker, tự khởi động lại nếu nó trả lỗi, cho tới khi `stop`.
fn supervise<F>(name: &'static str, stop: Arc<AtomicBool>, worker: F)
where
    F: Fn(&Arc<AtomicBool>) -> anyhow::Result<()>,
{
    let mut backoff = 1u64;
    while !stop.load(Ordering::Relaxed) {
        match worker(&stop) {
            Ok(()) => break, // worker chủ động kết thúc
            Err(e) => {
                eprintln!("[guard] lớp '{name}' lỗi: {e}; thử lại sau {backoff}s");
                for _ in 0..backoff {
                    if stop.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(Duration::from_secs(1));
                }
                backoff = (backoff * 2).min(30);
            }
        }
    }
}

fn run_shield(rules: Vec<ShieldRule>, interval: Duration, dry_run: bool, stop: &Arc<AtomicBool>) -> anyhow::Result<()> {
    let mut shield = Shield::new(rules, dry_run);
    shield.baseline();
    while !stop.load(Ordering::Relaxed) {
        for e in shield.poll() {
            crate::shield::print_event(&e, false);
        }
        thread::sleep(interval);
    }
    Ok(())
}

fn fim_change(c: tripwire::Change) {
    tripwire::print_change(&c, false);
}

/// Dựng tường thành: lớp giám sát tiến trình + lớp canh file trọng yếu.
pub fn run(rules: Vec<ShieldRule>, tripwire_paths: Vec<PathBuf>, interval: Duration, dry_run: bool) -> ! {
    let stop = Arc::new(AtomicBool::new(false));
    // Dừng êm khi nhận SIGTERM/SIGINT (systemd gửi SIGTERM khi dừng dịch vụ).
    install_signal_handler(stop.clone());

    let n_rules = rules.len();
    let fim_on = tripwire::any_present(&tripwire_paths);
    eprintln!(
        "khien guard: {n_rules} khiên hành vi + {} lớp canh file{}",
        if fim_on { 1 } else { 0 },
        if dry_run { " (chế độ thử)" } else { "" }
    );

    let mut handles = Vec::new();

    let s1 = stop.clone();
    handles.push(thread::spawn(move || {
        supervise("shield", s1, |stop| run_shield(rules.clone(), interval, dry_run, stop));
    }));

    if fim_on {
        let s2 = stop.clone();
        handles.push(thread::spawn(move || {
            supervise("tripwire", s2, |stop| tripwire::watch(&tripwire_paths, stop, fim_change));
        }));
    }

    for h in handles {
        let _ = h.join();
    }
    std::process::exit(0);
}


// Xử lý tín hiệu bằng cách đặt cờ; chỉ dùng hàm async-signal-safe.
static STOP_FLAG: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
}

fn install_signal_handler(stop: Arc<AtomicBool>) {
    let handler = on_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    unsafe {
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGINT, handler);
    }
    // Cầu nối từ cờ tĩnh sang cờ dùng chung.
    thread::spawn(move || loop {
        if STOP_FLAG.load(Ordering::SeqCst) {
            stop.store(true, Ordering::SeqCst);
            break;
        }
        thread::sleep(Duration::from_millis(200));
    });
}
