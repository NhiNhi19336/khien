#!/usr/bin/env python3
"""Chấm khien bằng "đề lạ": các bài Atomic Red Team chưa từng dùng khi viết luật.

Cấu hình khien được chốt (commit bb9b22d) trước khi đọc lệnh của bài nào.
Chọn bài theo luật định trước: mọi bài Linux của 10 kỹ thuật dưới đây; chỉ
bỏ bài cho FreeBSD và bài cần thứ máy thử không có (systemd đang chạy, at,
wireguard). Không sửa luật sau khi chạy.

Đã đọc từng lệnh: không bài nào phá hủy; mọi bài có lệnh dọn dẹp, và
/etc/pam.d được sao lưu, trả lại sau cùng. Vẫn chỉ chạy trên máy thử.

Dùng (root): lab/art-heldout.py <thư-mục-yaml> <thư-mục-atomics> <khien> <ra>
"""
import json, os, pathlib, shutil, subprocess, sys, time, yaml

TECH = "T1037.004 T1053.002 T1053.006 T1136.001 T1543.002 T1546.004 T1548.001 T1552.001 T1552.004 T1556.003".split()
SKIP = {  # lý do bỏ, định trước khi chạy
    "T1053.002#2": "cần at/atd", "T1053.006#2": "cần systemd đang chạy", "T1053.006#3": "cần systemd đang chạy",
    "T1552.004#15": "cần wireguard",
}
USER = "nguoidung"

def sh(c, **kw):
    return subprocess.run(c, shell=True, **kw)

def run(argv, secs):
    # Truyền lệnh nguyên văn (không qua một lớp shell nữa), để lệnh nhiều dòng
    # giữ đúng xuống dòng.
    try:
        subprocess.run(argv, cwd="/tmp", timeout=secs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       stdin=subprocess.DEVNULL, env={**os.environ, "HOME": "/root"})
    except subprocess.TimeoutExpired:
        pass

def tests(ydir, atomics):
    for t in TECH:
        d = yaml.safe_load(open(f"{ydir}/{t}.yaml"))
        for i, a in enumerate(d["atomic_tests"], 1):
            if a.get("supported_platforms") != ["linux"] and "linux" not in a.get("supported_platforms", []):
                continue
            if "freebsd" in a["name"].lower():
                continue
            ex = a["executor"]
            args = {k: str(v.get("default")) for k, v in (a.get("input_arguments") or {}).items()}
            def sub(s):
                s = s or ""
                for k, v in args.items():
                    s = s.replace("#{%s}" % k, v)
                return s.replace("PathToAtomicsFolder", atomics).replace("$PathToAtomicsFolder", atomics)
            yield f"{t}#{i}", a["name"], ex["name"], sub(ex.get("command")), sub(ex.get("cleanup_command"))

def setup(out, khien):
    sh(f"id {USER} >/dev/null 2>&1 || useradd -m -s /bin/bash {USER}")
    sh(f"su {USER} -c 'mkdir -p ~/.ssh && [ -f ~/.ssh/id_ed25519 ] || ssh-keygen -q -t ed25519 -N \"\" -f ~/.ssh/id_ed25519'")
    cfg = open(pathlib.Path(__file__).parent.parent / "deploy/khien.toml").read().replace("nguoidung", USER)
    cfg = cfg.replace('state_dir = "/var/lib/khien"', f'state_dir = "{out}/state"')
    (out / "khien.toml").write_text(cfg)
    sh(f"{khien} setup --config {out}/khien.toml", stdout=subprocess.DEVNULL)
    shutil.copytree("/etc/pam.d", out / "pam.d.bak", dirs_exist_ok=True)
    log = open(out / "guard.jsonl", "w")
    g = subprocess.Popen([khien, "guard", "--config", str(out / "khien.toml")], stdout=log, stderr=subprocess.DEVNULL,
                         env={**os.environ, "RUST_BACKTRACE": "0"})
    time.sleep(2)
    return g

def new_events(out, pos):
    lines = (out / "guard.jsonl").read_text().splitlines()
    return [json.loads(l) for l in lines[pos:] if l.startswith("{")], len(lines)

def label(e):
    ev = e["event"]
    if e["layer"] in ("execgate", "shield"):
        return f'{e["layer"]}:{ev.get("rule")}'
    if e["layer"] == "secrets":
        return f'secrets:{ev.get("target")}'
    return e["layer"]

def main():
    ydir, atomics, khien, out = sys.argv[1:5]
    out = pathlib.Path(out); out.mkdir(parents=True, exist_ok=True)
    g = setup(out, khien)
    rows, pos = [], new_events(out, 0)[1]
    try:
        for tid, name, ex, cmd, clean in tests(ydir, atomics):
            if tid in SKIP:
                rows.append((tid, name, "bỏ: " + SKIP[tid])); continue
            shell = "bash" if ex == "bash" else "sh"
            run([shell, "-c", cmd], 60)
            time.sleep(1.5)
            evs, pos = new_events(out, pos)
            hits = sorted({label(e) for e in evs if e["layer"] != "khien"})
            if clean.strip():
                run([shell, "-c", clean], 30)
            time.sleep(1)
            pos = new_events(out, pos)[1]  # bỏ sự kiện do dọn dẹp
            rows.append((tid, name, " ".join(hits) or "-"))
            print(f"{tid:14} {(' '.join(hits) or '-')[:70]:70} {name[:50]}", flush=True)
    finally:
        g.terminate(); g.wait()
        shutil.rmtree("/etc/pam.d"); shutil.copytree(out / "pam.d.bak", "/etc/pam.d")
        sh(f"userdel -r {USER} 2>/dev/null; rm -f /root/.env.prod")
    with open(out / "results.tsv", "w") as f:
        for r in rows:
            f.write("\t".join(r) + "\n")
    ran = [r for r in rows if not r[2].startswith("bỏ")]
    print(f"\nphát hiện {sum(r[2] != '-' for r in ran)}/{len(ran)} bài chạy được; bỏ {len(rows) - len(ran)}")

if __name__ == "__main__":
    main()
