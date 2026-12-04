# khien

Khiên chống mã độc trên Linux, viết bằng Rust. Thay vì chờ vá từng lỗ hổng,
khien chặn *hành vi khai thác* — che lỗ trong lúc chưa có bản vá. Kèm một lab
mô phỏng tấn công vô hại để chấm điểm chính nó.

## Nó là gì, không là gì

**Là:** một dự án nghiên cứu phòng thủ viết bằng Rust, chạy được và tự chấm
điểm được. Mọi lớp đều kiểm chứng trên môi trường thật ở đây — chữ ký,
heuristic, khiên hành vi, cách ly hoàn tác, detonation, honeytoken, honeypot,
cổng exec bằng fanotify. Nó giải thích được từng quyết định: bắt gì, vì luật nào.

**Không là:** phần mềm diệt virus dùng cho production. Mới chỉ thử với mẫu mô
phỏng vô hại do chính dự án viết, chưa đọ với mã độc thật, chưa qua kiểm thử độc
lập. Kỹ thuật nào chưa có luật thì không thấy. eBPF LSM mới dừng ở mức tham
chiếu, chưa chặn end-to-end được trên máy phát triển này (lý do: kernel lockdown,
xem `ebpf-lsm/README.md`).

**Lằn ranh:** chỉ tước vũ khí — diệt, cách ly, vô hiệu, đánh lừa trên sân nhà.
Không trưng dụng: không chiếm mã độc, không tự lan, không phản công. Cố ý giữ vậy.

## Triết lý

Khien là khiên, không phải vũ khí. Nó đứng yên một chỗ và chỉ chặn cái chạy
tới nó. Ranh giới tự đặt ra:

- Được phép **tước vũ khí**: diệt tiến trình, cách ly file, vô hiệu hóa.
- Không **trưng dụng**: không chiếm quyền một con mã độc rồi sai khiến nó,
  không tự lan sang máy khác, không phản công. Những thứ đó mất kiểm soát y
  như thứ chúng định trị, và thường quơ trúng bên thứ ba.

Hai thước đo quan trọng nhất, mượn hình ảnh con chó giữ nhà: **cắn trúng trộm**
(tỉ lệ phát hiện) và **không cắn chủ** (tỉ lệ báo nhầm bằng 0). Một cái khiên
bắt nhầm tiến trình lành còn nguy hơn không có khiên.

## Các lớp

1. **Chữ ký** — so sha256 và mẫu byte. Chính xác, nhưng chỉ bắt được cái đã biết.
2. **Heuristic** — chấm entropy ELF để đoán file bị nén/mã hóa.
3. **Khiên hành vi** — quét tiến trình mới, so với luật mô tả hành vi khai
   thác: web server sinh shell / trình thông dịch / công cụ tải / công cụ tạo
   hầm, chạy từ memfd, mở reverse shell, nạp module kernel… Đổi con mã độc nào
   cũng dính, miễn hành vi giống. Đây là trọng tâm.
4. **Cách ly có thể hoàn tác** — file bị bắt được XOR và khóa quyền, không xóa;
   `restore` trả lại nguyên vẹn. Rối hay khó đọc không phải bằng chứng có tội,
   nên không bao giờ xóa thẳng.
5. **Detonation** — cho mẫu chạy trong hộp cát cắt mạng rồi soi bộ nhớ nó
   bằng chính bộ luật quét file. Bắt được mẫu sạch trên đĩa nhưng phải tự giải
   nén ra RAM khi chạy. Ép mã độc tự khai, không điều khiển nó.

Chạy chung mọi lớp bằng một tiến trình giám sát, tự phục hồi khi lỗi:

```
khien guard              # shield polling + canh file trọng yếu
```

Kèm `khien.service` (systemd, `Restart=always`) cho độ bền ở cấp tiến trình.

Lớp giám sát tiến trình có hai cách chặn:

- **Polling** (`khien shield`) — quét `/proc` theo chu kỳ, diệt sau khi tiến
  trình đã chạy. Đơn giản, nhưng có độ trễ và có thể sót tiến trình rất ngắn.
- **Cổng exec** (`khien execgate`) — dùng `fanotify` `FAN_OPEN_EXEC_PERM` xét
  mỗi lần một file sắp chạy và từ chối *trước khi* nó chạy dòng đầu (execve trả
  về EPERM). Cần CAP_SYS_ADMIN. Bắt file trên đĩa, không bắt memfd — memfd để
  lớp polling lo. Hướng production dùng eBPF LSM để bao cả hai; xem `ebpf-lsm/`.

### Hai lớp đánh lừa (deception)

Mạnh bất đối xứng: rẻ với mình, đắt với kẻ tấn công, gần như không báo nhầm,
vì tiến trình hợp lệ không có lý do chạm vào chúng. Cả hai đều ở sân nhà —
không tiêm vào mã độc, không phản công.

- **Honeytoken** (`khien honeytoken`) — file giả trông như bí mật (khóa AWS,
  `.env`, khóa SSH), mỗi file mang một canary riêng. `fanotify` báo pid của kẻ
  đọc trộm. Đây là bản hợp pháp của "dữ liệu tự tố cáo bị đánh cắp".
- **Honeypot** (`khien honeypot`) — dịch vụ giả (SSH/HTTP/Redis) ghi lại địa
  chỉ nguồn và byte đầu kẻ gửi. Chỉ quan sát để học cách địch dò quét.

Honeytoken `--block` giữ tiến trình lại tới khi trả lời, nên luôn lấy được đầy
đủ danh tính (pid, exe, dòng lệnh) và chặn luôn thao tác đọc trộm.

### Canh file trọng yếu (tripwire / FIM)

`khien tripwire` canh các file mà chỉnh sửa gần như luôn đáng ngờ
(`/etc/ld.so.preload`, `/etc/passwd`, `/etc/sudoers`, `~/.ssh/authorized_keys`…)
qua `fanotify` `FAN_MODIFY`. Ai sửa là báo kèm pid. Chỉ báo, không chặn: những
file này được hệ thống đọc liên tục, chặn mở sẽ làm hỏng máy.

## Chạy

Cần Rust 1.75+. Biên dịch và chạy bộ chấm điểm:

```
cargo test --release
cargo run --release --bin khien-bench
```

Chấm điểm các lớp nâng cao (detonation, honeytoken, honeypot, execgate).
execgate cần root; không có thì tự bỏ qua, không tính là trượt:

```
cargo run --release --bin khien-redteam
```

Các lệnh con:

```
khien scan <đường-dẫn> [--quarantine <thư-mục>]   # quét file
khien restore <sha256> --dir <thư-mục>            # trả file đã cách ly
khien shield [--dry-run] [--interval-ms 200]      # giám sát tiến trình (polling)
khien execgate <đường-dẫn-trên-mount> [--dry-run] # chặn exec trước khi chạy
khien detonate [chương-trình -- args...]          # nổ trong hộp cát, soi RAM
khien honeytoken plant <thư-mục>                  # đặt mồi nhử
khien honeytoken watch <thư-mục> [--block]        # canh mồi
khien honeypot [--addr IP:PORT] [--service ssh]   # máy bẫy
khien simulate [--lab <thư-mục>] [kỹ-thuật...]    # sinh mẫu tấn công
khien rules                                        # liệt kê luật đang nạp
```

Luật nằm trong `rules/*.toml` và được nhúng sẵn vào nhị phân; truyền
`--signatures` hoặc `--shields` để dùng file ngoài.

## Lab cô lập

`./run-lab.sh` dựng container với `--pids-limit`, `--network none` và hệ tập
tin chỉ đọc. Giới hạn số tiến trình là lớp chặn fork bomb ở hạ tầng: dù code
có lỗi đẻ tiến trình vô hạn, container cũng không đốt được máy thật.

## Kiểm thử có kiểm soát

Mỗi kỹ thuật mô phỏng là một ô trong ma trận nhầm lẫn. Không mẫu nào gây hại:
file mẫu không bao giờ được chạy, tiến trình mẫu chỉ gọi `sleep`, địa chỉ mạng
trỏ về 127.0.0.1 và không có kết nối nào được mở. Mỗi kỹ thuật gắn với một
chiến thuật trong khung MITRE ATT&CK.

Kết quả một lần chạy:

| kỹ thuật              | lớp  | ATT&CK    | kết luận  | ghi chú         |
|-----------------------|------|-----------|-----------|-----------------|
| file thử EICAR        | file | -         | bắt đúng  | 29 µs           |
| script reverse shell  | file | T1059.004 | bắt đúng  | 6 µs            |
| cấu hình đào coin     | file | T1496     | bắt đúng  | 4 µs            |
| ELF bị nén/mã hóa     | file | T1027.002 | bắt đúng  | entropy ~8      |
| văn bản sạch          | file | -         | sạch      | không báo nhầm  |
| ELF sạch (`ls`)       | file | -         | sạch      | không báo nhầm  |
| web server sinh shell | proc | T1505.003 | bắt đúng  | chặn sau 24 ms  |
| chạy từ memfd         | proc | T1620     | bắt đúng  | chặn sau 0 ms   |
| lệnh reverse shell    | proc | T1059.004 | bắt đúng  | chặn sau 1 ms   |
| chạy file trong /tmp  | proc | T1105     | bắt đúng  | chỉ báo         |

Tổng: phát hiện 8/8 mẫu độc, báo nhầm 0/2 mẫu sạch, chặn 3/3 hành vi cần diệt.

`khien-redteam` chấm bốn lớp nâng cao, một lần chạy (có root):

| lớp        | kết quả                                         |
|------------|-------------------------------------------------|
| detonation | bắt payload EICAR trong RAM dù đĩa sạch, ~300 ms |
| honeytoken | mồi dính, báo pid kẻ đọc trộm                    |
| honeypot   | ghi lại địa chỉ và byte dò quét                 |
| execgate   | chặn web-shell exec trước khi chạy (EPERM)       |

Cả hai bộ chấm điểm thoát với mã khác 0 nếu có mục không đạt — dùng được trong
CI. (honeytoken ở chế độ thông báo có thể không kịp lấy pid của tiến trình sống
rất ngắn; chế độ `--block` giữ tiến trình lại nên lấy được.)

## Giới hạn

Đây là khiên luật, chưa phải khiên "thông minh". Nó chính xác và giải thích
được, nhưng kỹ thuật nào chưa có luật thì không thấy. Phát hiện bất thường
bằng học máy là hướng sau, không phải bản này — và sẽ không được gắn nhãn
thông minh khi chưa phải.

Lằn ranh cố định: khien chỉ **tước vũ khí** (diệt, cách ly, vô hiệu, đánh lừa
trên sân nhà). Nó không **trưng dụng** — không chiếm mã độc rồi sai khiến,
không tự lan, không phản công, không xóa log máy người khác. Những việc đó
phạm pháp và thường trúng nạn nhân khác trong chuỗi, nên không nằm trong dự án.
Muốn truy chuỗi tấn công đa quốc gia thì gom bằng chứng đưa CERT/cơ quan chức
năng, nơi có thẩm quyền xuyên biên giới.

Lớp cổng exec và hộp cát cần quyền cao (CAP_SYS_ADMIN) và nên chạy trong môi
trường cô lập. Mẫu mô phỏng vô hại nhưng vẫn chỉ nên chạy trong lab.

Backend eBPF LSM (`ebpf-lsm/`) là hướng chặn exec mạnh hơn (bao cả memfd ngay
tại kernel). Chương trình biên dịch và parse được; nạp được trên host không
bật kernel lockdown. Trên microVM phát triển hiện tại, lockdown chế độ
`integrity` (ép từ cấu hình kernel) chặn nạp chương trình BPF loại LSM, nên
bước chặn end-to-end chưa kiểm chứng được ở đây — chi tiết trong
`ebpf-lsm/README.md`. Lớp đã kiểm chứng cho "chặn trước khi chạy" là
`khien execgate` (fanotify), vốn không cần nạp code vào kernel.

## Về dự án

Dự án do Chill khởi xướng và dẫn dắt: ý tưởng gốc ("thay vì vá chưa xong thì tạo
khiên"), hướng nghiên cứu, các lằn ranh đạo đức (tước vũ khí chứ không trưng
dụng), và từng bước đẩy phạm vi — từ khiên hành vi, đánh lừa, tới hộp cát và
eBPF. Phần hiện thực mã nguồn do Claude (Claude Code) viết dưới sự điều hướng
đó. Mọi quyết định "làm gì, không làm gì" là của Chill.
