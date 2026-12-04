# eBPF LSM backend (tham chiếu)

Chương trình eBPF LSM chặn exec ngay tại kernel, ở hook `bprm_check_security`.
Đây là hướng production cho cổng chặn exec của khien: so với `fanotify execgate`,
nó **bắt được cả exec từ memfd** (fileless), chỗ fanotify thua, vì quyết định
dựa trên tiến trình gọi chứ không dựa trên file nằm trên mount.

## Cách hoạt động

`exec_lsm.bpf.c` hook `lsm/bprm_check_security`, lấy comm của tiến trình đang
gọi `execve` bằng `bpf_get_current_comm`, và trả `-EPERM` nếu comm nằm trong
danh sách cấm (ví dụ `fakeweb` — web server giả trong lab). Vì web server bị
khai thác fork ra con rồi mới `execve` shell, tại thời điểm `bprm_check` comm
vẫn là tên tiến trình cha kế thừa, nên khớp được mà không cần deref struct
kernel (không cần vmlinux.h).

Bộ nạp `loader.rs` dùng `aya` (thuần Rust, không cần libbpf) để nạp chương
trình C đã biên dịch và gắn hook, kèm tự kiểm.

## Build & chạy

```
./build.sh
sudo ./target/release/khien-ebpf-lsm   # chạy trong thư mục này
```

Yêu cầu kernel: `CONFIG_BPF_LSM=y`, có `bpf` trong danh sách LSM đang bật
(`cat /sys/kernel/security/lsm`), BTF tại `/sys/kernel/btf/vmlinux`.

## Trạng thái kiểm thử — đọc kỹ

Đã verify tới đâu, trên môi trường phát triển (microVM Firecracker):

- Kernel có `CONFIG_BPF_LSM=y`, `bpf` nằm trong danh sách LSM đang bật, BTF có.
- `clang -target bpf` biên dịch chương trình ra ELF có BTF hợp lệ.
- `aya` parse được object và dựng được chương trình.

Chưa verify được ở đây, và lý do:

- `BPF_PROG_LOAD` cho chương trình LSM trả **EPERM** (log verifier rỗng), vì
  kernel đang ở **lockdown chế độ `integrity`, ép cứng từ cấu hình kernel**
  (`/sys/kernel/security/lockdown` = `[integrity]`). Lockdown integrity chặn
  nạp mọi chương trình BPF đọc được bộ nhớ kernel — gồm LSM và tracing. Không
  tắt được lúc chạy; phải khởi động một kernel không bật lockdown.
- Chương trình `socket_filter` tối thiểu thì nạp được, xác nhận bpf() hoạt
  động và chỉ các loại đọc-bộ-nhớ-kernel bị lockdown chặn.

Nói ngắn: **chương trình này sẽ nạp và chặn trên host không bật lockdown; ở
microVM hiện tại thì không, do lockdown.** Bước chặn end-to-end chưa chạy được
ở đây, nên đừng coi là đã kiểm chứng trên môi trường này.

Lớp đã kiểm chứng chạy thật cho "chặn trước khi chạy" là `khien execgate`
(fanotify) — và chính vì nó không nạp code vào kernel nên lockdown không đụng
tới. Trong môi trường siết chặt, đó lại là lớp bền hơn.
