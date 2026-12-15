#!/usr/bin/env bash
# Thử khien dưới systemd thật, theo đúng các bước cài trong README. Chỉ chạy
# trên máy thử bỏ đi được (CI dùng máy ubuntu của GitHub): cài vào
# /usr/local/bin, /etc/khien, /etc/systemd/system, đặt mồi trong thư mục nhà.
# Cách chạy: cargo build --release && sudo deploy/thu-systemd.sh
set -euo pipefail
[ "$(id -u)" = 0 ] || { echo "cần root"; exit 1; }
u=${SUDO_USER:?chạy bằng sudo từ một tài khoản thường}
home=$(getent passwd "$u" | cut -d: -f6)
fail=0

# Cài như README; tuần tra 5 giây một lần, chuông báo gọi thử một trang https.
install -m 0755 target/release/khien /usr/local/bin/khien
install -d -m 0700 /etc/khien
sed -e "s|/home/nguoidung|$home|g; s|\"nguoidung\"|\"$u\"|g; s|interval_s = 900|interval_s = 5|" deploy/khien.toml > /etc/khien/khien.toml
cat >> /etc/khien/khien.toml <<'EOF'
[notify]
cmd = ["sh", "-c", "curl -s -m 10 -o /dev/null -w '%{http_code}\\n' https://api.github.com >> /var/lib/khien/notify.log"]
EOF
chmod 0600 /etc/khien/khien.toml
sudo -u "$u" mkdir -p -m 0700 "$home/.ssh"
[ -e "$home/.ssh/id_ed25519" ] || sudo -u "$u" ssh-keygen -q -t ed25519 -N '' -f "$home/.ssh/id_ed25519"
khien setup --config /etc/khien/khien.toml
install -m 0644 khien.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now khien

log() { journalctl -u khien --no-pager -o cat ${since:+--since "$since"}; }
expect() { # chuỗi cần thấy trong journal, mô tả
    for _ in $(seq 30); do log | grep -qF -- "$1" && { echo "ĐẠT    $2"; return; }; sleep 1; done
    echo "TRƯỢT  $2 (không thấy: $1)"; fail=1
}

expect "bắt đầu canh: shield, execgate /, tripwire, secrets, patrol, sshguard" "chạy đủ các lớp dưới systemd"
expect "tuần tra: đã lập mốc" "tuần tra lập mốc"
sudo -u "$u" cat "$home/backup-cu/id_rsa" > /dev/null
expect "\"path\":\"$home/backup-cu/id_rsa\"" "đọc mồi bị bắt"
sudo -u "$u" cat "$home/.ssh/id_ed25519" > /dev/null
expect "\"path\":\"$home/.ssh/id_ed25519\"" "đọc khóa SSH thật bằng chương trình lạ bị bắt"
python3 -m http.server 47123 > /dev/null 2>&1 & srv=$!
expect "cổng tcp 47123" "tuần tra thấy cổng lạ"
kill $srv
for _ in 1 2 3 4 5; do logger -t sshd "Failed password for root from 203.0.113.9 port 4242 ssh2"; done
expect '"ip":"203.0.113.9"' "canh SSH thấy dò mật khẩu"
sleep 2
if grep -qvx 000 /var/lib/khien/notify.log 2>/dev/null; then echo "ĐẠT    chuông báo ra được mạng ($(sort -u /var/lib/khien/notify.log | tr '\n' ' '))"
else echo "TRƯỢT  chuông báo không ra được mạng"; fail=1; fi
khien report --json --config /etc/khien/khien.toml | tee /tmp/khien-report.json | head -c 400; echo
python3 -c "import json,sys; c=json.load(open('/tmp/khien-report.json'))['counts']; sys.exit(0 if all(k in c for k in ('secrets','patrol','sshguard')) else 1)" \
    && echo "ĐẠT    report --json đếm đủ lớp" || { echo "TRƯỢT  report --json thiếu lớp"; fail=1; }

# Bị kill -9 thì systemd dựng lại, và khien báo lần trước kết thúc bất thường.
systemctl kill -s KILL khien
expect "kết thúc bất thường" "bị kill -9 thì tự dựng lại và để lại dấu"
systemctl is-active -q khien && echo "ĐẠT    dịch vụ chạy lại" || { echo "TRƯỢT  dịch vụ không chạy lại"; fail=1; }
systemctl stop khien
grep -q '^stopped' /var/lib/khien/state && echo "ĐẠT    dừng sạch, ghi trạng thái" || { echo "TRƯỢT  không ghi trạng thái dừng"; fail=1; }

# Pha 2: chặn thật (dry_run = false, canh SSH block = true). Chỉ trên máy CI.
me=$(hostname -I | awk '{print $1}')
sed -i -e 's/^dry_run = true/dry_run = false/; s/^block = false/block = true/; s|^allow = \["192.168.1.0/24"\]|allow = ["198.51.100.0/24"]|' /etc/khien/khien.toml
sleep 1; since=$(date '+%F %T')
systemctl start khien
expect "bắt đầu canh: shield, execgate /, tripwire, secrets, patrol, sshguard" "chạy lại ở chế độ chặn thật"
sleep 3
code=0; /usr/local/bin/khien __fakeweb 1 || code=$?
[ $code = 126 ] && echo "ĐẠT    execgate chặn web server sinh shell (execve trả EPERM)" || { echo "TRƯỢT  web server sinh shell không bị chặn (mã $code)"; fail=1; }
expect '"rule":"web-server-spawns-shell","verdict":"CHẶN"' "execgate ghi CHẶN vào journal"
khien simulate fileless --secs 10 | tee /tmp/khien-sim.txt
grep -q "bị diệt" /tmp/khien-sim.txt && echo "ĐẠT    shield diệt chương trình chạy từ memfd" || { echo "TRƯỢT  shield không diệt memfd"; fail=1; }
expect '"outcome":"killed"' "shield ghi đã diệt vào journal"
sudo -u "$u" cat "$home/.ssh/id_ed25519" > /dev/null 2>&1 && { echo "TRƯỢT  chương trình lạ vẫn đọc được khóa SSH"; fail=1; } || echo "ĐẠT    chương trình lạ bị từ chối đọc khóa SSH"
sudo -u "$u" ssh-keygen -y -f "$home/.ssh/id_ed25519" > /dev/null && echo "ĐẠT    ssh-keygen (được phép) vẫn đọc được khóa" || { echo "TRƯỢT  chặn nhầm ssh-keygen"; fail=1; }

for ip in 203.0.113.9 198.51.100.4 127.0.0.1 "$me"; do
    for _ in 1 2 3 4 5; do logger -t sshd "Failed password for root from $ip port 4242 ssh2"; done
done
expect '"ip":"203.0.113.9"' "canh SSH thấy dò mật khẩu"
sleep 2
set4=$(nft list set inet khien ban4)
grep -qF 203.0.113.9 <<<"$set4" && echo "ĐẠT    nft chặn IP dò mật khẩu" || { echo "TRƯỢT  nft không chặn 203.0.113.9"; fail=1; }
for ip in 198.51.100.4 127.0.0.1 "$me"; do
    grep -qF " $ip" <<<"$set4" && { echo "TRƯỢT  tự chặn nhầm $ip"; fail=1; } || echo "ĐẠT    không chặn $ip (được tha / chính máy)"
done
# Gói từ IP bị chặn phải rơi thật: gắn tạm hai IP thử vào lo rồi gọi máy chủ cục bộ.
ip addr add 203.0.113.9/32 dev lo; ip addr add 198.51.100.4/32 dev lo
python3 -m http.server 47124 > /dev/null 2>&1 & srv=$!; sleep 1
curl -s -m 3 -o /dev/null --interface 203.0.113.9 http://203.0.113.9:47124/ && { echo "TRƯỢT  gói từ IP bị chặn vẫn vào"; fail=1; } || echo "ĐẠT    gói từ IP bị chặn bị rơi"
curl -s -m 3 -o /dev/null --interface 198.51.100.4 http://198.51.100.4:47124/ && echo "ĐẠT    IP được tha vẫn vào" || { echo "TRƯỢT  IP được tha bị chặn"; fail=1; }
curl -s -m 3 -o /dev/null http://127.0.0.1:47124/ && echo "ĐẠT    loopback vẫn thông" || { echo "TRƯỢT  loopback bị chặn"; fail=1; }
kill $srv; ip addr del 203.0.113.9/32 dev lo; ip addr del 198.51.100.4/32 dev lo
[ "$(curl -s -m 10 -o /dev/null -w '%{http_code}' https://api.github.com)" != 000 ] && echo "ĐẠT    máy vẫn ra mạng sau khi chặn" || { echo "TRƯỢT  máy mất mạng"; fail=1; }
systemctl stop khien
nft delete table inet khien

[ $fail = 0 ] || { echo "--- journal"; log | tail -60; systemctl status khien --no-pager || true; }
exit $fail
