# eBPF LSM cho khien

Chương trình eBPF gắn vào bốn hook LSM của kernel:

- `bprm_check_security`: chặn exec khi tiến trình gọi có comm bị cấm (web
  server giả `fakeweb` trong lab). Quyết định theo người gọi nên bắt được cả
  exec từ memfd, chỗ `khien execgate` (fanotify) không bắt được.
- `task_kill`, `ptrace_access_check`, `bpf`: tự bảo vệ. Tiến trình trong map
  `protected` (bộ nạp, và pid truyền bằng `--protect`, vd khien guard) không
  nhận được tín hiệu, không bị đọc bộ nhớ hay `/proc/<pid>/environ`, và không
  tiến trình nào khác gọi được `bpf()` để gỡ chương trình — kể cả root.

Ngoại lệ có chủ ý: pid 1 (systemd) vẫn gửi tín hiệu được, để máy còn tắt
được và `systemctl stop khien` còn dùng được; khien ghi lại lần dừng đó.

## Build và kiểm

```
./build.sh                    # clang -target bpf, rồi bộ nạp Rust (aya)
sudo ./target/release/khien-ebpf-lsm exec_lsm.bpf.o [--hold] [--protect PID]
./vm-test.sh                  # kiểm đầu-cuối trong máy ảo QEMU
```

Cần kernel có `CONFIG_BPF_LSM=y`, `bpf` trong danh sách LSM (tham số khởi
động `lsm=...,bpf`), BTF ở `/sys/kernel/btf/vmlinux`, và không bật lockdown.

## Đã kiểm tới đâu

Trong máy ảo QEMU (kernel Ubuntu 24.04 6.8, `lsm=...,bpf`, lockdown tắt),
`vm-test.sh` cho kết quả:

```
ĐẠT  exec thường: được
ĐẠT  exec khi comm=fakeweb: bị từ chối (errno 1)
ĐẠT  con gửi tín hiệu cho khien: bị từ chối (errno 1)
ĐẠT  con đọc /proc/khien/environ: bị từ chối (errno 13)
ĐẠT  con gọi bpf(): bị từ chối (errno 1)
ĐẠT  đối chứng: con gửi tín hiệu cho tiến trình thường: được
== root trong shell: kill -9 94
sh: can't kill pid 94: Operation not permitted
ĐẠT  khien vẫn sống
```

Trên microVM phát triển thì không nạp được: kernel ở đó ép lockdown
`integrity`, chặn mọi chương trình BPF loại LSM (BPF_PROG_LOAD trả EPERM).
Đó là lý do phải dựng máy ảo riêng.

## Giới hạn

- Root vẫn còn đường: sửa tham số khởi động hay đổi kernel rồi khởi động
  lại, nạp module kernel (nên đặt `kernel.modules_disabled=1` sau khi khởi
  động), hoặc nhờ systemd (pid 1) dừng khien — đường này để lại dấu.
- Luật chặn exec ở đây mới là ví dụ theo comm. Bộ luật đầy đủ vẫn nằm ở
  `khien execgate` trong không gian người dùng.
- Mới kiểm trong máy ảo, chưa trên máy thật đang chạy systemd.
