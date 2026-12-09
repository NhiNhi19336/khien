# Thiết kế: khien trên một máy Linux

Mục tiêu nhỏ và cụ thể: một máy Linux của một người (laptop hay VPS nhỏ),
chủ máy cũng là quản trị. khien không thay cập nhật bản vá, tường lửa hay sao
lưu; nó thêm một lớp canh và để lại dấu khi có chuyện.

## Kẻ địch giả định

1. **Dịch vụ bị khai thác** (web, ứng dụng mở cổng): kẻ địch có quyền của dịch
   vụ, muốn chạy shell, tải công cụ, cài chỗ bám trụ.
2. **Chạy nhầm thứ độc** dưới tài khoản người dùng (gói npm/pip, script tải
   về): muốn lấy khóa SSH, token, file `.env`, rồi bám trụ qua `.bashrc`.
3. **Đã có root**: khien chỉ còn để lại dấu, trừ khi có eBPF tự bảo vệ.

## Lớp nào lo việc gì

| lớp | lo tình huống | chặn hay báo |
|-----|---------------|--------------|
| execgate (fanotify, dấu theo hệ tập tin) | 1 | chặn luật `kill`, báo luật `alert` |
| shield (quét /proc) | 1, memfd, reverse shell | như trên |
| secrets: khóa SSH + mồi | 2 | chặn |
| tripwire: file bám trụ hệ thống và trong nhà | 1, 2, 3 | báo |
| baseline `--only` dịch vụ | 1 | báo |
| eBPF LSM tự bảo vệ | 3 | chặn kill/ptrace/bpf |
| trạng thái chạy, ai dừng khien | 3 | báo |

Cấu hình ở `deploy/khien.toml`; mỗi mục có chú thích lý do.

## Triển khai

1. Cài theo mục "Dùng ngay" trong README, giữ `dry_run = true`.
2. Một tuần đầu: `journalctl -u khien` mỗi ngày. Có gì hợp lệ bị báo thì thêm
   chương trình vào `allow` hoặc bỏ đường dẫn đó.
3. Học baseline cho dịch vụ trong cùng tuần (`khien baseline learn`), bật
   mục `[baseline]` với `only` là các dịch vụ ổn định.
4. Đổi `dry_run = false`.
5. Nếu kernel cho phép (không lockdown, có `lsm=...,bpf`): chạy bộ nạp eBPF
   với `--protect <pid khien>`.

## Đọc sự kiện

- `secrets` chặn đọc khóa: có chương trình lạ muốn lấy khóa. Xem `cmd` và
  `parent`, gỡ thứ vừa cài, đổi khóa nếu thấy đã bị đọc trước khi bật khien.
- `secrets` đọc mồi: gần như chắc chắn có kẻ lục máy. Mồi không có lý do hợp
  lệ để bị đọc.
- `tripwire`: file khởi động bị sửa. Nếu không phải mình hay trình cập nhật
  gói (`dpkg`) thì mở file ra xem dòng mới thêm.
- `khien`: "lần chạy trước kết thúc bất thường" hay "bị yêu cầu dừng bởi…" mà
  không phải mình: coi như máy đã mất root.

## Việc nên làm kèm (không phải khien)

Cập nhật tự động (`unattended-upgrades`); SSH chỉ cho đăng nhập bằng khóa;
khóa SSH phần cứng (`ed25519-sk`) nếu có; `kernel.modules_disabled=1` sau
khởi động nếu không cần nạp module; sao lưu có bản ngoại tuyến.

## Giới hạn đã biết

Chương trình được phép vẫn dùng được bí mật (`ssh` dùng khóa; `gh auth token`
in token). Luật hành vi dựa vào tên tiến trình, đổi tên là né được một phần.
Root tắt được mọi thứ ở không gian người dùng; eBPF chặn phần lớn nhưng root
vẫn đổi được kernel hay tham số khởi động rồi khởi động lại. Đo trên dữ liệu
thật ở README, mục "Kết quả đo".
