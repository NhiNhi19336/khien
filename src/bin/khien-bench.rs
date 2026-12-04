//! Chấm điểm khien: chạy từng kỹ thuật mô phỏng, đối chiếu với kết quả mong
//! đợi, rồi in tỉ lệ phát hiện, tỉ lệ báo nhầm và độ trễ chặn.
//!
//! Đây là phần "kiểm thử có kiểm soát, so sánh tất cả": mỗi kỹ thuật là một ô
//! trong ma trận nhầm lẫn (bắt đúng / bỏ sót / báo nhầm).

use anyhow::Result;
use khien::scanner::Scanner;
use khien::shield::Shield;
use khien::{rules, sim};
use std::path::Path;
use std::time::{Duration, Instant};

#[derive(Default)]
struct Tally {
    tp: u32, // bắt đúng mẫu độc
    fn_: u32, // bỏ sót mẫu độc
    fp: u32, // báo nhầm mẫu sạch
    tn: u32, // bỏ qua đúng mẫu sạch
    blocked: u32,
    block_expected: u32,
    latencies: Vec<Duration>,
}

struct Row {
    label: &'static str,
    layer: &'static str,
    attack: &'static str,
    expected: String,
    got: String,
    verdict: &'static str,
    note: String,
}

fn judge_detection(expected: Option<&str>, hits: &[String]) -> (&'static str, bool /*counts as positive sample*/) {
    match expected {
        Some(rule) if hits.iter().any(|h| h == rule) => ("BẮT ĐÚNG", true),
        Some(_) => ("BỎ SÓT", true),
        None if hits.is_empty() => ("SẠCH", false),
        None => ("BÁO NHẦM", false),
    }
}

fn run_file_layer(sc: &Scanner, lab: &Path, t: &mut Tally, rows: &mut Vec<Row>) -> Result<()> {
    for &tech in sim::Technique::FILES {
        let sp = sim::spec(tech);
        let path = sim::write_file(tech, lab)?;
        let start = Instant::now();
        let findings = sc.scan_file(&path)?.unwrap_or_default();
        let dt = start.elapsed();
        let hits: Vec<String> = findings.iter().map(|f| f.rule.clone()).collect();
        let (verdict, is_malicious) = judge_detection(sp.expected_rule, &hits);
        match (is_malicious, verdict) {
            (true, "BẮT ĐÚNG") => t.tp += 1,
            (true, _) => t.fn_ += 1,
            (false, "SẠCH") => t.tn += 1,
            (false, _) => t.fp += 1,
        }
        t.latencies.push(dt);
        rows.push(Row {
            label: sp.label,
            layer: "file",
            attack: sp.attack,
            expected: sp.expected_rule.unwrap_or("(sạch)").to_string(),
            got: if hits.is_empty() { "-".into() } else { hits.join(",") },
            verdict,
            note: format!("{} µs", dt.as_micros()),
        });
    }
    Ok(())
}

fn run_process_layer(lab: &Path, t: &mut Tally, rows: &mut Vec<Row>) -> Result<()> {
    let rules = rules::load_shields(None)?;
    for &tech in sim::Technique::PROCESSES {
        let sp = sim::spec(tech);
        // Khiên mới, chỉ xét tiến trình xuất hiện sau mốc này.
        let mut shield = Shield::new(rules.clone(), false);
        shield.baseline();

        let spawned = Instant::now();
        let mut child = sim::spawn(tech, lab, 5)?;
        let child_id = child.id() as i32;

        // Quét nhanh cho tới khi tiến trình (hoặc con của nó) bị chặn, tối đa 3 s.
        let mut matched_rules: Vec<String> = Vec::new();
        let mut block_latency = None;
        let deadline = spawned + Duration::from_secs(3);
        while Instant::now() < deadline {
            for ev in shield.poll() {
                matched_rules.push(ev.rule.clone());
                if ev.outcome == "killed" && block_latency.is_none() {
                    block_latency = Some(spawned.elapsed());
                }
            }
            if matched_rules.iter().any(|r| r == sp.expected_rule.unwrap_or("")) && (!sp.must_block || block_latency.is_some()) {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }

        let status = child.wait()?;
        let child_killed = sim::was_killed(status);
        let _ = child_id;

        let (verdict, _) = judge_detection(sp.expected_rule, &matched_rules);
        let verdict = if verdict == "BẮT ĐÚNG" { "BẮT ĐÚNG" } else { verdict };
        if verdict == "BẮT ĐÚNG" {
            t.tp += 1;
        } else {
            t.fn_ += 1;
        }

        let note;
        if sp.must_block {
            t.block_expected += 1;
            if child_killed || block_latency.is_some() {
                t.blocked += 1;
                match block_latency {
                    Some(l) => {
                        t.latencies.push(l);
                        note = format!("chặn sau {} ms", l.as_millis());
                    }
                    None => note = "tiến trình bị diệt".into(),
                }
            } else {
                note = "KHÔNG chặn được".into();
            }
        } else {
            note = if child_killed { "đã diệt (chỉ cần báo)".into() } else { "chạy hết (đúng, chỉ báo)".into() };
        }

        rows.push(Row {
            label: sp.label,
            layer: "proc",
            attack: sp.attack,
            expected: sp.expected_rule.unwrap_or("(sạch)").to_string(),
            got: if matched_rules.is_empty() { "-".into() } else { dedup(matched_rules) },
            verdict,
            note,
        });
    }
    Ok(())
}

fn dedup(mut v: Vec<String>) -> String {
    v.sort();
    v.dedup();
    v.join(",")
}

fn pct(num: u32, den: u32) -> String {
    if den == 0 {
        "n/a".into()
    } else {
        format!("{:.0}%", 100.0 * num as f64 / den as f64)
    }
}

fn main() -> Result<()> {
    // Bắt buộc: nếu tiến trình này là mẫu web-shell được sinh ra, chạy vai đó
    // rồi thoát. Không có dòng này, khien-bench sẽ tự gọi lại chính nó.
    sim::intercept_subprocess();

    let lab = std::env::temp_dir().join("khien-bench-lab");
    sim::prepare_lab(&lab)?;
    let sc = Scanner::new(rules::load_signatures(None)?)?;

    let mut t = Tally::default();
    let mut rows = Vec::new();
    run_file_layer(&sc, &lab, &mut t, &mut rows)?;
    run_process_layer(&lab, &mut t, &mut rows)?;

    println!("\n=== KẾT QUẢ KHIEN ===\n");
    println!("{:<24} {:<5} {:<10} {:<26} {:<26} {:<10} ghi chú", "kỹ thuật", "lớp", "ATT&CK", "mong đợi", "khien bắt", "kết luận");
    println!("{}", "-".repeat(132));
    for r in &rows {
        println!(
            "{:<24} {:<5} {:<10} {:<26} {:<26} {:<10} {}",
            r.label, r.layer, r.attack, r.expected, r.got, r.verdict, r.note
        );
    }

    let malicious = t.tp + t.fn_;
    let benign = t.fp + t.tn;
    let p50 = percentile(&t.latencies, 50);
    let p95 = percentile(&t.latencies, 95);

    println!("\n--- tổng kết ---");
    println!("mẫu độc            : {malicious}  (bắt đúng {}, bỏ sót {})", t.tp, t.fn_);
    println!("mẫu sạch           : {benign}  (sạch {}, báo nhầm {})", t.tn, t.fp);
    println!("tỉ lệ phát hiện     : {}", pct(t.tp, malicious));
    println!("tỉ lệ báo nhầm      : {}", pct(t.fp, benign));
    println!("khiên chặn được    : {}/{}  ({})", t.blocked, t.block_expected, pct(t.blocked, t.block_expected));
    if let (Some(a), Some(b)) = (p50, p95) {
        println!("độ trễ (p50/p95)   : {} / {}", fmt_dur(a), fmt_dur(b));
    }

    let ok = t.fn_ == 0 && t.fp == 0 && t.blocked == t.block_expected;
    println!("\n{}", if ok { "TẤT CẢ ĐẠT" } else { "CÓ MỤC CHƯA ĐẠT" });
    std::fs::remove_dir_all(&lab).ok();
    if !ok {
        std::process::exit(1);
    }
    Ok(())
}

fn percentile(src: &[Duration], p: usize) -> Option<Duration> {
    if src.is_empty() {
        return None;
    }
    let mut v = src.to_vec();
    v.sort();
    let idx = (v.len() * p / 100).min(v.len() - 1);
    Some(v[idx])
}

fn fmt_dur(d: Duration) -> String {
    if d.as_millis() >= 1 {
        format!("{} ms", d.as_millis())
    } else {
        format!("{} µs", d.as_micros())
    }
}
