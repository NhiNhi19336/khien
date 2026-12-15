//! Sổ trực và chuông báo. Mỗi sự kiện của guard ghi một dòng JSON vào
//! `state_dir/events.jsonl`; có `[notify]` thì dòng đó còn được đẩy vào stdin
//! của lệnh người dùng đặt (vd curl gửi Telegram), tối đa `max_per_hour` tin.

use crate::config::NotifyCfg;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const LOG: &str = "events.jsonl";
const OLD_LOG: &str = "events.jsonl.1";
const MAX_LOG: u64 = 10 << 20;

struct Sink {
    dir: PathBuf,
    notify: Option<NotifyCfg>,
    sent: Mutex<(u64, u32)>, // (giờ, số tin đã gửi trong giờ đó)
}

static SINK: OnceLock<Sink> = OnceLock::new();

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Bật sổ trực cho tiến trình này. Lệnh lẻ không gọi thì `record` không làm gì.
pub fn init(dir: &Path, notify: Option<NotifyCfg>) {
    let _ = SINK.set(Sink { dir: dir.to_owned(), notify, sent: Mutex::new((0, 0)) });
}

pub fn record(layer: &str, ev: &Value) {
    let Some(s) = SINK.get() else { return };
    let line = json!({ "t": now(), "layer": layer, "event": ev }).to_string();
    if let Err(e) = append(&s.dir, &line) {
        eprintln!("[sổ trực] không ghi được: {e}");
    }
    if let Some(n) = &s.notify {
        let mut st = s.sent.lock().unwrap_or_else(|e| e.into_inner());
        match count(&mut st, now() / 3600, n.max_per_hour) {
            Some(true) => ring(&n.cmd, line),
            Some(false) => ring(&n.cmd, json!({"t": now(), "layer": "khien", "event": {"what": format!(
                "đã gửi {} tin trong giờ này, phần còn lại chỉ ghi vào sổ trực", n.max_per_hour)}}).to_string()),
            None => {}
        }
    }
}

/// Đếm tin trong giờ: Some(true) gửi, Some(false) gửi một tin báo đã chạm trần, None bỏ.
fn count(st: &mut (u64, u32), hour: u64, max: u32) -> Option<bool> {
    if st.0 != hour {
        *st = (hour, 0);
    }
    st.1 = st.1.saturating_add(1);
    match st.1 {
        n if n <= max => Some(true),
        n if n == max + 1 => Some(false),
        _ => None,
    }
}

fn append(dir: &Path, line: &str) -> std::io::Result<()> {
    let log = dir.join(LOG);
    if fs::metadata(&log).is_ok_and(|m| m.len() > MAX_LOG) {
        fs::rename(&log, dir.join(OLD_LOG))?;
    }
    // Sự kiện chứa dòng lệnh của tiến trình, có thể lộ bí mật: chỉ root đọc.
    OpenOptions::new().create(true).append(true).mode(0o600).open(&log)?.write_all(format!("{line}\n").as_bytes())
}

/// Chạy lệnh báo (không qua shell) ở luồng riêng để guard không bị chậm.
fn ring(cmd: &[String], msg: String) {
    let cmd = cmd.to_vec();
    std::thread::spawn(move || {
        let r = Command::new(&cmd[0]).args(&cmd[1..]).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().and_then(|mut c| {
            // Lệnh không đọc stdin thì ghi lỗi ống vỡ; vẫn đợi để không để lại zombie.
            let _ = c.stdin.take().map(|mut i| i.write_all(msg.as_bytes()));
            c.wait()
        });
        match r {
            Ok(st) if !st.success() => eprintln!("[chuông] {} thoát {st}", cmd[0]),
            Err(e) => eprintln!("[chuông] không chạy được {}: {e}", cmd[0]),
            _ => {}
        }
    });
}

/// Đọc sổ trực `hours` giờ gần nhất: trạng thái guard, số sự kiện mỗi lớp, vài sự kiện mới nhất.
pub fn report(dir: &Path, hours: u64, recent: usize) -> Value {
    let since = now().saturating_sub(hours * 3600);
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut last: Vec<Value> = Vec::new();
    for f in [OLD_LOG, LOG] {
        for line in fs::read_to_string(dir.join(f)).unwrap_or_default().lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            if v["t"].as_u64().is_some_and(|t| t >= since) {
                *counts.entry(v["layer"].as_str().unwrap_or("?").to_owned()).or_default() += 1;
                last.push(v);
            }
        }
    }
    let skip = last.len().saturating_sub(recent);
    let state = fs::read_to_string(dir.join("state")).unwrap_or_else(|_| "chưa chạy".into());
    json!({ "hours": hours, "state": state.trim(), "total": counts.values().sum::<u64>(), "counts": counts, "recent": last.split_off(skip) })
}

pub fn print_report(r: &Value) {
    println!("Guard: {}", r["state"].as_str().unwrap_or("?"));
    println!("{} giờ qua: {} sự kiện", r["hours"], r["total"]);
    for (layer, n) in r["counts"].as_object().into_iter().flatten() {
        println!("  {layer:<10} {n}");
    }
    for v in r["recent"].as_array().into_iter().flatten() {
        let ago = now().saturating_sub(v["t"].as_u64().unwrap_or(0)) / 60;
        let ev: String = v["event"].to_string().chars().take(160).collect();
        println!("  {ago:>4} phút trước [{}] {ev}", v["layer"].as_str().unwrap_or("?"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limit_per_hour() {
        let mut st = (0, 0);
        let got: Vec<_> = (0..4).map(|_| count(&mut st, 7, 2)).collect();
        assert_eq!(got, [Some(true), Some(true), Some(false), None]);
        assert_eq!(count(&mut st, 8, 2), Some(true), "sang giờ mới thì đếm lại");
        assert_eq!(count(&mut (0, 0), 1, 0), Some(false), "max 0: chỉ một tin báo trần");
    }

    #[test]
    fn report_counts_recent_and_skips_junk() {
        let dir = std::env::temp_dir().join(format!("khien-journal-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let old = json!({"t": 1, "layer": "shield", "event": {}}).to_string();
        append(&dir, &old).unwrap();
        append(&dir, "dòng hỏng").unwrap();
        for i in 0..3 {
            append(&dir, &json!({"t": now(), "layer": "patrol", "event": {"i": i}}).to_string()).unwrap();
        }
        let r = report(&dir, 24, 2);
        assert_eq!(r["total"], 3);
        assert_eq!(r["counts"]["patrol"], 3);
        assert_eq!(r["recent"].as_array().unwrap().len(), 2);
        assert_eq!(r["recent"][1]["event"]["i"], 2);
        assert_eq!(r["state"], "chưa chạy");
        fs::remove_dir_all(&dir).unwrap();
    }
}
