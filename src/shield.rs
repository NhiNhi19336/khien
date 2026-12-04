//! Lớp khiên hành vi: quét /proc theo chu kỳ, so tiến trình mới với luật.
//!
//! Đây là bản dùng polling nên có độ trễ bằng chu kỳ quét và có thể sót tiến
//! trình sống ngắn hơn chu kỳ. Bản sau sẽ thay bằng eBPF để chặn ngay tại exec.

use crate::proc::{self, ProcInfo, ProcKey};
use crate::rules::{Action, Severity, ShieldRule};
use serde::Serialize;
use std::collections::HashSet;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct Event {
    pub rule: String,
    pub severity: Severity,
    pub attack: Option<String>,
    /// alert | killed | kill-failed | would-kill
    pub outcome: &'static str,
    pub unix_ms: u128,
    pub process: ProcInfo,
    #[serde(skip)]
    pub at: Instant,
}

pub struct Shield {
    rules: Vec<ShieldRule>,
    seen: HashSet<ProcKey>,
    self_pid: i32,
    dry_run: bool,
}

impl Shield {
    pub fn new(rules: Vec<ShieldRule>, dry_run: bool) -> Self {
        Self { rules, seen: HashSet::new(), self_pid: std::process::id() as i32, dry_run }
    }

    /// Ghi nhận mọi tiến trình đang chạy mà không xét, để chỉ xét cái mới.
    pub fn baseline(&mut self) {
        self.seen = proc::list_pids().into_iter().filter_map(proc::key).collect();
    }

    pub fn poll(&mut self) -> Vec<Event> {
        let mut current = HashSet::new();
        let mut events = Vec::new();
        for pid in proc::list_pids() {
            if pid == self.self_pid {
                continue;
            }
            let Some(key) = proc::key(pid) else { continue };
            if !self.seen.contains(&key) {
                if let Some(info) = proc::read(pid) {
                    events.extend(self.evaluate(info));
                }
            }
            current.insert(key);
        }
        self.seen = current;
        events
    }

    fn evaluate(&self, info: ProcInfo) -> Vec<Event> {
        let matched: Vec<&ShieldRule> = self.rules.iter().filter(|r| r.matches(&info)).collect();
        if matched.is_empty() {
            return Vec::new();
        }
        let wants_kill = matched.iter().any(|r| r.action == Action::Kill);
        let kill_outcome = if !wants_kill {
            "alert"
        } else if self.dry_run {
            "would-kill"
        } else if unsafe { libc::kill(info.pid, libc::SIGKILL) } == 0 {
            "killed"
        } else {
            "kill-failed"
        };
        let at = Instant::now();
        let unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        matched
            .into_iter()
            .map(|r| Event {
                rule: r.name.clone(),
                severity: r.severity,
                attack: r.attack.clone(),
                outcome: if r.action == Action::Kill { kill_outcome } else { "alert" },
                unix_ms,
                process: info.clone(),
                at,
            })
            .collect()
    }
}

pub fn print_event(e: &Event, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(e) {
            println!("{s}");
        }
        return;
    }
    let p = &e.process;
    println!(
        "[{}] {} {} pid={} exe={} parent={} cmd={:?} -> {}",
        e.severity,
        e.rule,
        e.attack.as_deref().unwrap_or("-"),
        p.pid,
        p.exe.as_deref().unwrap_or("?"),
        p.parent_comm,
        p.cmdline,
        e.outcome
    );
}

pub fn run(rules: Vec<ShieldRule>, interval: Duration, dry_run: bool, json: bool, include_existing: bool) -> ! {
    let n = rules.len();
    let mut shield = Shield::new(rules, dry_run);
    if !include_existing {
        shield.baseline();
    }
    eprintln!(
        "khien shield: {n} khiên, chu kỳ {} ms{}",
        interval.as_millis(),
        if dry_run { ", chế độ thử (không diệt)" } else { "" }
    );
    loop {
        for e in shield.poll() {
            print_event(&e, json);
        }
        std::thread::sleep(interval);
    }
}
