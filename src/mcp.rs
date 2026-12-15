//! Máy chủ MCP qua stdio (JSON-RPC, mỗi dòng một tin) để trợ lý AI hỏi khien.
//! Chỉ đọc: báo cáo sổ trực và tuần tra không lưu mốc. Không có công cụ nào
//! chặn, diệt hay xóa; việc đó để người dùng quyết.

use serde_json::{json, Value};
use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};

fn tools() -> Value {
    json!([
        {
            "name": "khien_report",
            "description": "Sổ trực khien: trạng thái guard, số sự kiện mỗi lớp và các sự kiện mới nhất trong N giờ qua.",
            "inputSchema": {"type": "object", "properties": {
                "hours": {"type": "integer", "minimum": 1, "default": 24},
                "recent": {"type": "integer", "minimum": 0, "default": 10}
            }}
        },
        {
            "name": "khien_patrol",
            "description": "Tuần tra máy: cổng nghe, file SUID, tài khoản, khóa SSH, cron, systemd... mới, mất hay đổi so với mốc. Không lưu mốc mới.",
            "inputSchema": {"type": "object", "properties": {}}
        }
    ])
}

fn call(dir: &Path, name: &str, args: &Value) -> Result<Value, String> {
    let n = |k: &str, d: u64| args[k].as_u64().unwrap_or(d);
    match name {
        "khien_report" => Ok(crate::journal::report(dir, n("hours", 24).max(1), n("recent", 10) as usize)),
        "khien_patrol" => crate::patrol::check(dir, false)
            .map(|c| json!({ "no_baseline": c.is_none(), "changes": c.unwrap_or_default() }))
            .map_err(|e| format!("{e:#}")),
        _ => Err(format!("không có công cụ {name}")),
    }
}

/// Trả lời một tin; None với thông báo (không có id).
fn handle(dir: &Path, msg: &Value) -> Option<Value> {
    let id = msg.get("id")?.clone();
    let p = &msg["params"];
    let result = match msg["method"].as_str().unwrap_or("") {
        "initialize" => json!({
            "protocolVersion": p["protocolVersion"].as_str().unwrap_or("2025-06-18"),
            "capabilities": {"tools": {}},
            "serverInfo": {"name": "khien", "version": env!("CARGO_PKG_VERSION")}
        }),
        "ping" => json!({}),
        "tools/list" => json!({ "tools": tools() }),
        "tools/call" => {
            let (text, err) = match call(dir, p["name"].as_str().unwrap_or(""), &p["arguments"]) {
                Ok(v) => (v.to_string(), false),
                Err(e) => (e, true),
            };
            json!({ "content": [{"type": "text", "text": text}], "isError": err })
        }
        m => return Some(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32601, "message": format!("không hỗ trợ {m}")}})),
    };
    Some(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

pub fn serve(dir: PathBuf) -> anyhow::Result<()> {
    let mut out = std::io::stdout().lock();
    for line in std::io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(msg) => handle(&dir, &msg),
            Err(e) => Some(json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": e.to_string()}})),
        };
        if let Some(r) = reply {
            writeln!(out, "{r}")?;
            out.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn speaks_json_rpc() {
        let dir = std::env::temp_dir().join(format!("khien-mcp-{}", std::process::id()));
        let ask = |m: Value| handle(&dir, &m);
        let init = ask(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}})).unwrap();
        assert_eq!(init["result"]["protocolVersion"], "2025-03-26");
        assert!(ask(json!({"jsonrpc": "2.0", "method": "notifications/initialized"})).is_none());
        let list = ask(json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})).unwrap();
        assert_eq!(list["result"]["tools"].as_array().unwrap().len(), 2);
        let r = ask(json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "khien_report", "arguments": {"hours": 1}}})).unwrap();
        assert_eq!(r["result"]["isError"], false);
        let body: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["total"], 0);
        let bad = ask(json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "khien_kill"}})).unwrap();
        assert_eq!(bad["result"]["isError"], true);
        let unk = ask(json!({"jsonrpc": "2.0", "id": 5, "method": "resources/list"})).unwrap();
        assert_eq!(unk["error"]["code"], -32601);
        assert!(!dir.exists(), "công cụ chỉ đọc, không tạo gì");
    }
}
