//! Máy bẫy (honeypot): một dịch vụ giả, cô lập, không làm gì có ích. Mọi kết
//! nối tới nó đều đáng ngờ, vì không có lý do hợp lệ nào để gõ cửa.
//!
//! Chỉ ghi nhận: địa chỉ nguồn và vài byte đầu kẻ gửi. Không chạy lệnh, không
//! trả dữ liệu thật. Mục đích là học cách kẻ tấn công dò quét, không phải dụ
//! rồi phản công.

use anyhow::{Context, Result};
use serde::Serialize;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Serialize)]
pub struct Probe {
    pub unix_ms: u128,
    pub peer: String,
    /// Vài byte đầu, phần in được; byte lạ thay bằng '.'.
    pub first_bytes: String,
    pub byte_count: usize,
}

fn banner(service: &str) -> &'static [u8] {
    match service {
        "ssh" => b"SSH-2.0-OpenSSH_8.9p1\r\n",
        "http" => b"HTTP/1.1 401 Unauthorized\r\nServer: nginx\r\n\r\n",
        "redis" => b"-NOAUTH Authentication required.\r\n",
        _ => b"\r\n",
    }
}

fn printable(buf: &[u8]) -> String {
    buf.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect()
}

fn handle(mut stream: TcpStream, service: &str) -> Result<Probe> {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_else(|_| "?".into());
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    // Gửi banner giả để kẻ dò nghĩ là dịch vụ thật và khai thêm.
    let _ = stream.write_all(banner(service));
    let mut buf = [0u8; 512];
    let n = stream.read(&mut buf).unwrap_or(0);
    Ok(Probe {
        unix_ms: SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0),
        peer,
        first_bytes: printable(&buf[..n]),
        byte_count: n,
    })
}

/// Phục vụ đúng một kết nối trên một listener đã mở. Dùng cho chấm điểm.
pub fn serve_once(listener: &TcpListener, service: &str) -> Result<Probe> {
    let (stream, _) = listener.accept()?;
    handle(stream, service)
}

/// Lắng nghe trên cổng, gọi `on_probe` cho mỗi lần bị gõ cửa.
/// `once` để kiểm thử: dừng sau một kết nối.
pub fn listen(addr: &str, service: &str, once: bool, mut on_probe: impl FnMut(Probe)) -> Result<()> {
    let listener = TcpListener::bind(addr).with_context(|| format!("không mở được {addr}"))?;
    eprintln!("khien honeypot: giả làm {service} tại {}", listener.local_addr()?);
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Ok(p) = handle(s, service) {
                    on_probe(p);
                }
                if once {
                    break;
                }
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

pub fn print_probe(p: &Probe, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(p) {
            println!("{s}");
        }
        return;
    }
    println!("[BẪY DÍNH] {} gửi {} byte: {:?}", p.peer, p.byte_count, p.first_bytes);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn logs_a_probe() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let t = thread::spawn(move || {
            let (s, _) = listener.accept().unwrap();
            handle(s, "ssh").unwrap()
        });
        let mut c = TcpStream::connect(addr).unwrap();
        let mut banner = [0u8; 64];
        let _ = c.read(&mut banner);
        c.write_all(b"GET / evil").unwrap();
        drop(c);
        let probe = t.join().unwrap();
        assert_eq!(probe.first_bytes, "GET / evil");
        assert_eq!(probe.byte_count, 10);
    }

    #[test]
    fn printable_scrubs_bytes() {
        assert_eq!(printable(b"ok\x00\xff!"), "ok..!");
    }
}
