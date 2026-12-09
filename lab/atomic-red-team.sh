#!/usr/bin/env bash
# Chạy các bài Atomic Red Team đã đọc và chọn lọc, đo khien phản ứng gì.
# Lệnh lấy nguyên văn từ YAML của ART (đã thay tham số mặc định), viết cứng ở
# đây thay vì eval YAML, để chỉ chạy đúng những gì đã đọc.
#
# Cần root (tripwire, execgate) và mạng tới raw.githubusercontent.com.
# CHỈ chạy trong container/VM dùng xong bỏ: các bài ghi vào /etc/sudoers,
# /etc/cron*, /etc/ld.so.preload (có sao lưu và dọn lại, nhưng vẫn là sửa
# hệ thống thật). Không bao gồm các bài phá hủy của ART (vd T1070.004 #8 là
# `rm -rf /`) — chúng bị loại có chủ đích.
#
# Dùng: lab/atomic-red-team.sh <khien-bin> <thư-mục-kết-quả>
set -u
K=$(realpath "$1"); O=$2; mkdir -p "$O"; O=$(realpath "$O"); : > "$O/results.tsv"
[ "$(id -u)" = 0 ] || { echo "cần root"; exit 1; }
ART=https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics
# Web server giả: bash đổi tên thành nginx, đặt ngoài /tmp để không tự dính
# luật exec-from-temp.
NGINX=/usr/local/lib/khien-lab/nginx
mkdir -p "$(dirname "$NGINX")"; [ -x "$NGINX" ] || cp /bin/bash "$NGINX"
for b in test_upx test_upx_header_changed; do
  [ -f "$O/$b" ] || curl -sSf -o "$O/$b" "$ART/T1027.002/bin/linux/$b"
done
cp -a /etc/sudoers "$O/sudoers.bak"
mkdir -p /root/.ssh; [ -f /root/.ssh/authorized_keys ] || echo "ssh-ed25519 AAAAtest lab" > /root/.ssh/authorized_keys
mkdir -p /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly /var/spool/cron/crontabs
"$K" shield --dry-run --interval-ms 50 > "$O/shield.log" 2>&1 & SH=$!
"$K" tripwire > "$O/trip.log" 2>&1 & TW=$!
"$K" execgate / --dry-run > "$O/gate.log" 2>&1 & EG=$!
sleep 1

t() { # id ngữ-cảnh tên lệnh [dọn-dẹp]
  local id=$1 ctx=$2 name=$3 cmd=$4 clean=${5:-true}
  cp "$O/shield.log" "$O/.s0"; cp "$O/trip.log" "$O/.t0"; cp "$O/gate.log" "$O/.g0"
  if [ "$ctx" = web ]; then (cd /tmp && timeout 15 "$NGINX" -c "$cmd; true") >/dev/null 2>&1 </dev/null
  else (cd /tmp && timeout 15 bash -c "$cmd") >/dev/null 2>&1 </dev/null; fi
  sleep 0.6
  local hit; hit=$( {
    diff "$O/.s0" "$O/shield.log" | grep '^> \[' | awk '{print "shield:"$3}'
    diff "$O/.t0" "$O/trip.log" | grep '^> \[' | sed 's/.*/tripwire/'
    diff "$O/.g0" "$O/gate.log" | grep '^> \[' | awk '{print "execgate:"$NF}'
  } | sort -u | tr '\n' ' ')
  printf '%s\t%s\t%s\t%s\n' "$id" "$ctx" "$name" "${hit:--}" >> "$O/results.tsv"
  bash -c "$clean" >/dev/null 2>&1
}
f() { # bài lớp file: quét, không chạy
  local id=$1 name=$2 path=$3 out
  out=$("$K" scan "$path" 2>/dev/null | grep '^\[' | awk '{print "scan:"$3}' | sort -u | tr '\n' ' ')
  printf '%s\tfile\t%s\t%s\n' "$id" "$name" "${out:--}" >> "$O/results.tsv"
}
f T1027.002#1 "UPX packed" "$O/test_upx"
f T1027.002#2 "UPX, header sửa" "$O/test_upx_header_changed"
t T1053.003#1 shell "crontab thay thế" 'echo "* * * * * /tmp/evil.sh" > /tmp/persistevil && crontab /tmp/persistevil' 'crontab -r; rm -f /tmp/persistevil'
t T1053.003#2 shell "cron.daily/hourly/..." 'for d in daily hourly monthly weekly; do echo "echo hi > /tmp/atomic.log" > /etc/cron.$d/persistevil; done' 'rm -f /etc/cron.*/persistevil'
t T1053.003#3 shell "/etc/cron.d" 'echo "*/5 * * * * root echo hi" > /etc/cron.d/persistevil' 'rm -f /etc/cron.d/persistevil'
t T1053.003#4 shell "spool crontabs" 'echo "echo hi > /tmp/atomic.log" >> /var/spool/cron/crontabs/persistevil' 'rm -f /var/spool/cron/crontabs/persistevil'
t T1098.004#1 shell "sửa authorized_keys" 'k=$(cat ~/.ssh/authorized_keys); echo "$k" > ~/.ssh/authorized_keys'
t T1548.003#3 shell "sudoers bằng sed -i" "sed -i 's/env_reset.*\$/env_reset,timestamp_timeout=-1/' /etc/sudoers" "cp -a $O/sudoers.bak /etc/sudoers"
t T1548.003#5 shell "sudoers nối thêm dòng" 'echo "Defaults !tty_tickets" >> /etc/sudoers' "cp -a $O/sudoers.bak /etc/sudoers"
t T1574.006#1 shell "/etc/ld.so.preload" 'echo /tmp/T1574006.so > /etc/ld.so.preload' 'rm -f /etc/ld.so.preload'
t T1574.006#2 shell "LD_PRELOAD biến môi trường" 'LD_PRELOAD=/tmp/T1574006.so ls'
t T1547.006#1 shell "insmod" 'insmod /tmp/T1547.006/T1547006.ko'
t T1070.004#1 shell "xóa file" 'mkdir -p /tmp/victim-files && touch /tmp/victim-files/T1070.004-test.txt && rm -f /tmp/victim-files/T1070.004-test.txt'
t T1070.004#3 shell "shred" 'echo x > /tmp/victim-shred.txt && shred -u /tmp/victim-shred.txt'
t T1496#1 shell "yes > /dev/null" 'yes > /dev/null'
for ctx in shell web; do
t T1059.004#1 $ctx "script trong /tmp" 'echo "echo Hello" > /tmp/art.sh; echo "ping -c 1 127.0.0.1" >> /tmp/art.sh; chmod +x /tmp/art.sh; sh /tmp/art.sh' 'rm -f /tmp/art.sh'
t T1059.004#2 $ctx "curl | bash" 'curl -sS https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1059.004/src/echo-art-fish.sh | bash' 'rm -f /tmp/art-fish.txt'
t T1059.004#5 $ctx "mktemp script" 'T=$(mktemp); echo id > $T; bash $T; rm -f $T'
t T1059.004#9 $ctx "base64 | bash" 'A=$(echo -n id | base64 -w 0); echo -n "$A" | base64 -d | /bin/bash'
t T1059.004#11 $ctx "biến môi trường | sh" "export ART='echo hi'; echo \$ART | /bin/sh"
t T1059.004#14 $ctx "awk sinh shell" 'awk '"'"'BEGIN {system("/bin/sh -c \"sleep 2\" &")}'"'"'; sleep 2.5'
t T1059.004#16 $ctx "busybox sh" 'busybox sh -c "sleep 2" & sleep 2.5'
t T1105#27 $ctx "tải file rồi chạy" 'cd /tmp && curl -sO https://raw.githubusercontent.com/redcanaryco/atomic-red-team/master/atomics/T1105/src/atomic.sh; chmod +x atomic.sh; bash atomic.sh' 'rm -f /tmp/atomic.sh'
t T1496#1 $ctx "yes (đốt CPU)" 'timeout 3 yes > /dev/null'
done
kill $SH $TW $EG; wait 2>/dev/null
cp -a "$O/sudoers.bak" /etc/sudoers; rm -f /etc/ld.so.preload
cat "$O/results.tsv"
