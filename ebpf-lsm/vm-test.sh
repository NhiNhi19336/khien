#!/usr/bin/env bash
# Kiểm eBPF LSM đầu-cuối trong máy ảo QEMU, với kernel Ubuntu 24.04 khởi động
# bằng lsm=...,bpf và không lockdown. Dùng khi máy đang dùng không nạp được
# chương trình LSM (vd lockdown). Không cần KVM; khởi động mất vài giây.
# Cần: qemu-system-x86, busybox-static, cpio, apt (để tải kernel), ./build.sh đã chạy.
set -euo pipefail
cd "$(dirname "$0")"
W=${1:-$(mktemp -d)}; mkdir -p "$W/k" "$W/ir"
KVER=${KVER:-$(apt-cache search '^linux-image-unsigned-6\.8\.0-[0-9]+-generic$' | awk '{print $1}' | sort -V | tail -1 | sed 's/linux-image-unsigned-//')}
if [ ! -f "$W/k/root/boot/vmlinuz-$KVER" ]; then
  (cd "$W/k" && apt-get download -q "linux-image-unsigned-$KVER" >/dev/null && dpkg-deb -x linux-image-unsigned-*.deb root)
fi
I=$W/ir; mkdir -p $I/{bin,proc,sys,dev,tmp,root,lib/x86_64-linux-gnu,lib64}
cp /usr/bin/busybox $I/bin/; ln -sf busybox $I/bin/sh
for l in $(ldd target/release/khien-ebpf-lsm | grep -o '/lib[^ ]*'); do cp "$l" "$I$l"; done
cp target/release/khien-ebpf-lsm exec_lsm.bpf.o $I/root/
cat > $I/init <<'IN'
#!/bin/sh
/bin/busybox --install -s /bin
mount -t proc proc /proc; mount -t sysfs sys /sys; mount -t securityfs none /sys/kernel/security; mount -t devtmpfs dev /dev
echo "LSM: $(cat /sys/kernel/security/lsm)  LOCKDOWN: $(cat /sys/kernel/security/lockdown)"
cd /root && ./khien-ebpf-lsm exec_lsm.bpf.o --hold > l.log 2>&1 &
sleep 4; cat /root/l.log
P=$(grep -o 'giữ chạy, pid [0-9]*' /root/l.log | grep -o '[0-9]*$')
[ -n "$P" ] || { echo "TRƯỢT bộ nạp không chạy"; poweroff -f; }
# Chạy kill từ một shell con: chính /init là pid 1, mà pid 1 (systemd) là
# ngoại lệ có chủ ý, để máy còn tắt được.
echo "== root trong shell: kill -9 $P"; sh -c "kill -9 $P"; sleep 1
[ -d /proc/$P ] && echo "ĐẠT  khien vẫn sống" || echo "TRƯỢT khien đã chết"
sh -c "cat /proc/$P/environ" >/dev/null 2>&1 && echo "TRƯỢT root đọc được environ" || echo "ĐẠT  root không đọc được environ"
poweroff -f
IN
chmod +x $I/init; (cd $I && find . | cpio -o -H newc 2>/dev/null | gzip > "$W/ir.cpio.gz")
timeout 300 qemu-system-x86_64 -m 1024 -smp 2 -nographic -no-reboot -kernel "$W/k/root/boot/vmlinuz-$KVER" \
  -initrd "$W/ir.cpio.gz" -append "console=ttyS0 quiet lsm=landlock,lockdown,yama,integrity,apparmor,bpf panic=-1" \
  | tr -d '\r' | sed -n '/LSM:/,$p' | grep -v '^$'
