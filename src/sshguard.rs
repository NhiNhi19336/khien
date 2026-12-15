//! Canh cửa SSH: đọc log sshd, IP nào sai quá `max_failures` lần trong
//! `window_s` giây thì báo; bật `block` (và tắt dry_run) thì chặn IP đó bằng
//! nftables, tự gỡ sau `ban_s` giây. Chỉ chặn trên máy mình, không đụng tới IP.

use crate::config::SshguardCfg;
use anyhow::{bail, Context, Result};
use serde::Serialize;
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::IpAddr;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Debug, Serialize)]
pub struct Knock {
    pub ip: IpAddr,
    pub failures: usize,
    pub window_s: u64,
    pub blocked: bool,
}

/// IP trong một dòng log báo đăng nhập hỏng.
pub fn failed_ip(line: &str) -> Option<IpAddr> {
    if !(line.contains("Failed ") || line.contains("Invalid user ")) {
        return None;
    }
    // Tên đăng nhập do kẻ dò gõ nên có thể chứa " from ", lấy lần xuất hiện cuối.
    line.rsplit_once(" from ")?.1.split_whitespace().next()?.parse().ok()
}

/// Danh sách IP hay dải (vd 10.0.0.0/8) không bao giờ bị chặn.
pub struct Allow(Vec<(IpAddr, u8)>);

impl Allow {
    pub fn parse(list: &[String]) -> Result<Self> {
        let mut v = Vec::new();
        for s in list {
            let (ip, bits) = s.split_once('/').unwrap_or((s, ""));
            let ip: IpAddr = ip.parse().with_context(|| format!("IP được phép '{s}' sai"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = if bits.is_empty() { max } else { bits.parse().ok().filter(|b| *b <= max).with_context(|| format!("dải '{s}' sai"))? };
            v.push((ip, bits));
        }
        Ok(Self(v))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let bits = |ip: IpAddr| match ip {
            IpAddr::V4(a) => u128::from(u32::from(a)) << 96,
            IpAddr::V6(a) => u128::from(a),
        };
        // IPv4 viết dạng ::ffff:a.b.c.d vẫn là IPv4.
        let ip = match ip {
            IpAddr::V6(a) => a.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        ip.is_loopback()
            || self.0.iter().any(|&(net, n)| {
                net.is_ipv4() == ip.is_ipv4() && (n == 0 || (bits(net) ^ bits(ip)) >> (128 - u32::from(n)) == 0)
            })
    }
}

/// Đếm lần hỏng theo IP trong cửa sổ trượt.
#[derive(Default)]
pub struct Counter(HashMap<IpAddr, Vec<u64>>);

impl Counter {
    /// Ghi một lần hỏng lúc `t`; đủ ngưỡng thì trả về số lần và đặt lại.
    pub fn hit(&mut self, ip: IpAddr, t: u64, window: u64, max: usize) -> Option<usize> {
        if self.0.len() > 100_000 {
            self.0.retain(|_, v| v.last().is_some_and(|&l| l + window > t));
        }
        let v = self.0.entry(ip).or_default();
        v.retain(|&x| x + window > t);
        v.push(t);
        (v.len() >= max).then(|| self.0.remove(&ip).map_or(0, |v| v.len()))
    }
}

const NFT_SETUP: &str = "add table inet khien
delete table inet khien
table inet khien {
  set ban4 { type ipv4_addr; flags timeout; }
  set ban6 { type ipv6_addr; flags timeout; }
  chain input {
    type filter hook input priority -10; policy accept;
    ip saddr @ban4 drop
    ip6 saddr @ban6 drop
  }
}
";

fn nft(script: &str) -> Result<()> {
    let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).spawn().context("không chạy được nft")?;
    c.stdin.take().context("stdin nft")?.write_all(script.as_bytes())?;
    if !c.wait()?.success() {
        bail!("nft từ chối: {}", script.lines().next().unwrap_or(""));
    }
    Ok(())
}

/// IP của chính máy này (gắn được socket vào): không bao giờ tự chặn mình.
fn own(ip: IpAddr) -> bool {
    std::net::UdpSocket::bind((ip, 0)).is_ok()
}

fn ban(ip: IpAddr, secs: u64) -> Result<()> {
    let set = if ip.is_ipv4() { "ban4" } else { "ban6" };
    nft(&format!("add element inet khien {set} {{ {ip} timeout {secs}s }}\n"))
}

pub fn run(cfg: &SshguardCfg, dry: bool, stop: &AtomicBool, mut on: impl FnMut(Knock)) -> Result<()> {
    let allow = Allow::parse(&cfg.allow)?;
    // Không dựng được bảng nft thì vẫn canh, chỉ báo.
    let block = cfg.block && !dry && nft(NFT_SETUP).map_err(|e| eprintln!("[sshguard] {e}; chuyển sang chỉ báo")).is_ok();
    let mut child = Command::new(&cfg.source[0]).args(&cfg.source[1..]).stdout(Stdio::piped()).spawn()
        .with_context(|| format!("không chạy được {}", cfg.source[0]))?;
    let out = child.stdout.take().context("stdout nguồn log")?;
    // Đọc dòng bị chặn chờ log; luồng này giết nguồn log khi guard dừng để vòng đọc thoát.
    let pid = child.id() as libc::pid_t;
    let done = AtomicBool::new(false);
    std::thread::scope(|sc| {
        sc.spawn(|| {
            while !stop.load(Ordering::Relaxed) && !done.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            // SAFETY: gửi tín hiệu cho tiến trình con của chính mình.
            unsafe { libc::kill(pid, libc::SIGTERM) };
        });
        let mut counter = Counter::default();
        for line in BufReader::new(out).lines() {
            let Ok(line) = line else { break };
            let Some(ip) = failed_ip(&line) else { continue };
            let Some(n) = counter.hit(ip, crate::journal::now(), cfg.window_s, cfg.max_failures) else { continue };
            let blocked = block && !allow.contains(ip) && !own(ip) && ban(ip, cfg.ban_s).map_err(|e| eprintln!("[sshguard] {e}")).is_ok();
            on(Knock { ip, failures: n, window_s: cfg.window_s, blocked });
        }
        done.store(true, Ordering::Relaxed);
    });
    let _ = child.wait();
    if !stop.load(Ordering::Relaxed) {
        bail!("nguồn log {} dừng", cfg.source[0]);
    }
    Ok(())
}

pub fn print_knock(k: &Knock) {
    let act = if k.blocked { "ĐÃ CHẶN" } else { "BÁO" };
    println!("[SSH {act}] {} sai {} lần trong {} giây", k.ip, k.failures, k.window_s);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_sshd_lines() {
        let f = |l| failed_ip(l).map(|i| i.to_string());
        assert_eq!(f("Failed password for root from 203.0.113.9 port 51234 ssh2").as_deref(), Some("203.0.113.9"));
        assert_eq!(f("Failed password for invalid user a from 2001:db8::7 port 22 ssh2").as_deref(), Some("2001:db8::7"));
        assert_eq!(f("Invalid user oracle from 198.51.100.4 port 40000").as_deref(), Some("198.51.100.4"));
        // Kẻ dò cài IP giả vào tên đăng nhập: vẫn lấy IP thật ở cuối.
        assert_eq!(f("Invalid user x from 10.0.0.1 from 198.51.100.4 port 1").as_deref(), Some("198.51.100.4"));
        assert_eq!(f("Accepted publickey for nhi from 203.0.113.9 port 1 ssh2"), None);
        assert_eq!(f("Failed password for root from không-phải-ip port 1"), None);
        assert_eq!(f(""), None);
    }

    #[test]
    fn allow_list() {
        let a = Allow::parse(&["10.0.0.0/8".into(), "192.0.2.7".into(), "2001:db8::/32".into()]).unwrap();
        assert!(a.contains(ip("10.9.8.7")));
        assert!(a.contains(ip("::ffff:10.1.1.1")));
        assert!(a.contains(ip("192.0.2.7")));
        assert!(!a.contains(ip("192.0.2.8")));
        assert!(a.contains(ip("2001:db8:1::1")));
        assert!(!a.contains(ip("2001:db9::1")));
        assert!(a.contains(ip("127.0.0.1")) && a.contains(ip("::1")), "không bao giờ chặn chính máy mình");
        assert!(Allow::parse(&["0.0.0.0/0".into()]).unwrap().contains(ip("8.8.8.8")));
        assert!(Allow::parse(&["10.0.0.0/33".into()]).is_err());
        assert!(Allow::parse(&["abc".into()]).is_err());
        assert!(own(ip("127.0.0.1")) && own(ip("0.0.0.0")) && !own(ip("203.0.113.9")));
    }

    #[test]
    fn counts_within_window() {
        let mut c = Counter::default();
        let x = ip("203.0.113.9");
        assert_eq!(c.hit(x, 0, 60, 3), None);
        assert_eq!(c.hit(x, 10, 60, 3), None);
        assert_eq!(c.hit(x, 100, 60, 3), None, "hai lần đầu đã quá cửa sổ");
        assert_eq!(c.hit(x, 110, 60, 3), None);
        assert_eq!(c.hit(x, 120, 60, 3), Some(3));
        assert_eq!(c.hit(x, 121, 60, 3), None, "báo xong thì đếm lại");
    }

    #[test]
    fn reads_source_until_it_ends() {
        let cfg = SshguardCfg {
            source: vec!["printf".into(), "Failed password for root from 203.0.113.9 port 1\\n%.0s".into(), "1".into(), "2".into()],
            max_failures: 2,
            block: true,
            ..SshguardCfg::default()
        };
        let mut got = Vec::new();
        let err = run(&cfg, true, &AtomicBool::new(false), |k| got.push(k)).unwrap_err();
        assert!(err.to_string().contains("dừng"), "nguồn log tắt thì báo lỗi để guard chạy lại");
        assert_eq!(got.len(), 1);
        assert!(!got[0].blocked, "dry_run thì không chặn dù block = true");
    }
}
