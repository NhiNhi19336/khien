# khien

Khiên chống mã độc trên Linux, viết bằng Rust. Thay vì chờ vá từng lỗ hổng,
khien chặn *hành vi khai thác* — che lỗ trong lúc chưa có bản vá. Kèm kho khóa
có thuật toán hậu lượng tử được canh bằng fanotify, và các bộ đo để chấm điểm
chính nó, gồm cả bài kiểm thử của bên thứ ba (Atomic Red Team).

## Nó là gì, không là gì

**Là:** một dự án nghiên cứu phòng thủ viết bằng Rust, chạy được và có số đo.
Ngoài mẫu mô phỏng của chính dự án, nó đã được đo trên 83.685 file sạch thật
(báo nhầm), binary nén bằng UPX thật, và 33 bài Linux của Atomic Red Team — bộ
kiểm thử tấn công do bên thứ ba viết. Phần mật mã hậu lượng tử được đối chiếu
với một bản cài đặt độc lập. Lớp học thói quen exec được đo bằng tải bình thường
và kịch bản tấn công. Nó giải thích được từng quyết định: bắt gì, vì luật nào.

**Không là:** phần mềm diệt virus dùng cho production. Chưa đọ với mã độc thật
ngoài đời, chưa được ai bên ngoài kiểm định. Kẻ đã có shell quản trị thì lớp
hành vi gần như không thấy họ (chỉ còn lớp canh file trọng yếu). Kỹ thuật nào
chưa có luật thì không thấy. Lớp eBPF tự bảo vệ mới kiểm trong máy ảo, chưa
trên máy thật chạy systemd. Thư viện ML-KEM/ML-DSA dùng ở đây chưa được kiểm toán độc lập.
Lớp học thói quen chỉ là đếm tần suất, không phải học máy hay AI.

**Lằn ranh:** chỉ tước vũ khí — diệt, cách ly, vô hiệu, đánh lừa trên sân nhà.
Không trưng dụng: không chiếm mã độc, không tự lan, không phản công. Cố ý giữ vậy.

## Dùng ngay: canh khóa SSH trên một máy Linux

Đây là phần nhỏ nhất dùng được thật. Chỉ `ssh`, `ssh-add`, `ssh-agent`,
`ssh-keygen` mở được file khóa; mọi chương trình khác — kể cả `cat`, `cp` của
root, hay `ssh-keygen` bị tiêm `LD_PRELOAD` — bị chặn ngay lúc mở, kèm pid và
dòng lệnh của kẻ đọc. Có thêm mồi (khóa giả) ở chỗ kẻ trộm hay lục.

Không muốn tự biên dịch: mỗi lần CI chạy có sẵn `khien-linux-x86_64` trong mục
Artifacts, là nhị phân tĩnh chạy trên mọi Linux x86-64; bỏ bước build ở dưới.

```
cargo build --release
sudo install -m 0755 target/release/khien /usr/local/bin/khien
sudo install -d -m 0700 /etc/khien
sudo install -m 0600 deploy/khien.toml /etc/khien/   # sửa "nguoidung" thành tên mình
sudo khien setup --config /etc/khien/khien.toml       # đặt mồi, kiểm tra đường dẫn
sudo khien guard --config /etc/khien/khien.toml       # hoặc cài khien.service
```

Chạy bằng root, khien từ chối nạp file điều khiển nó (cấu hình, luật, mô hình
baseline, mốc tuần tra) nếu file hay thư mục cha không thuộc root hoặc người
khác ghi được: ai sửa được file đó là tự cho phép mình. Cài như trên là đạt.

Mẫu cấu hình để `dry_run = true` (chỉ báo). Chạy vài ngày, xem không có gì
hợp lệ bị báo, rồi đổi thành `false` để chặn thật.

Giới hạn: chương trình được phép vẫn *dùng* được khóa (đó là mục đích), và
root thì tắt được khien. Khóa bảo mật phần cứng (FIDO2, `ssh-keygen -t
ed25519-sk`) vẫn tốt hơn: không có file khóa nào để lấy cắp.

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
2. **Heuristic** — chấm entropy của *segment thực thi* trong ELF để đoán file
   bị nén/mã hóa. Đo trên segment chứ không trên toàn file, vì bảng dữ liệu và
   section debug nén hợp lệ cũng có entropy cao (xem "Kết quả đo").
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
khien guard --config /etc/khien/khien.toml   # mọi lớp bật trong cấu hình
```

Kèm `khien.service` (systemd, `Restart=always`) cho độ bền ở cấp tiến trình.

Lớp giám sát tiến trình có hai cách chặn:

- **Polling** (`khien shield`) — quét `/proc` theo chu kỳ, diệt sau khi tiến
  trình đã chạy. Đơn giản, nhưng có độ trễ và có thể sót tiến trình rất ngắn.
- **Cổng exec** (`khien execgate`) — dùng `fanotify` `FAN_OPEN_EXEC_PERM` xét
  mỗi lần một file sắp chạy và từ chối *trước khi* nó chạy dòng đầu (execve trả
  về EPERM). Cần CAP_SYS_ADMIN. Bắt file trên đĩa, không bắt memfd — memfd để
  lớp polling lo. Luật `kill` thì từ chối, luật `alert` thì chỉ báo. Hướng
  production dùng eBPF LSM để bao cả hai; xem `ebpf-lsm/`.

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

`khien tripwire` canh các file và thư mục mà thay đổi gần như luôn đáng ngờ
(`/etc/ld.so.preload`, `/etc/passwd`, `/etc/sudoers`, `/etc/sudoers.d/`,
`/etc/cron.*`, `/var/spool/cron/`, `/etc/systemd/system/`, `/etc/profile.d/`,
`~/.ssh/authorized_keys`…). Ai sửa, tạo, xóa hay thay file là báo kèm pid.

Canh theo *tên trong thư mục* (fanotify chế độ FID), không theo inode. Bản cũ
canh inode và Atomic Red Team lộ ra hai lỗ: file chưa tồn tại thì không canh
được, và `sed -i`/`visudo` thay file bằng đổi tên đè làm tripwire mù hẳn với
file đó từ lần ấy trở đi. Chỉ báo, không chặn: những file này được hệ thống
đọc liên tục, chặn sẽ làm hỏng máy.

### Kho khóa (vault) và mật mã hậu lượng tử

`khien vault` tạo, cất và canh khóa bí mật trên máy mình.

- Thuật toán: `ed25519`; `ml-dsa-65` (FIPS 204, ký số hậu lượng tử);
  `hybrid-sign` (Ed25519 + ML-DSA-65, chữ ký chỉ hợp lệ khi cả hai phần hợp
  lệ); `hybrid-kem` (X25519 + ML-KEM-768, FIPS 203) để niêm phong file. Dạng lai
  là cách làm khuyến nghị cho giai đoạn chuyển tiếp: chỉ bị phá khi cả thuật
  toán cổ điển lẫn hậu lượng tử cùng bị phá.
- Chỉ lưu seed. Seed được mã hóa trên đĩa bằng Argon2id (64 MiB, 3 vòng) và
  XChaCha20-Poly1305; tên khóa nằm trong dữ liệu xác thực nên đổi tên hay sửa
  một byte là giải mã hỏng.
- `vault guard` dùng `FAN_OPEN_PERM`: chỉ khien (và chương trình thêm bằng
  `--allow`) mở được file khóa. Kho có sẵn mồi nhử (khóa AWS, `.env`, khóa SSH
  giả); ai đọc mồi bị chặn và lộ đủ danh tính. Bản kê mồi cất trong
  `vault.toml`, file này cũng được canh — không đặt cạnh mồi như honeytoken thường.
- Mật mã lấy nguyên từ RustCrypto và dalek, khien chỉ ghép lại, không tự viết
  thuật toán.

Tự tấn công thử guard tìm ra ba đường vòng, đã đóng: đọc qua hardlink ở thư
mục khác, dời file khóa ra chỗ khác rồi đọc (sửa bằng dấu trên inode, phân
loại theo inode thay vì đường dẫn), và chạy chính khien với `LD_PRELOAD` để
tiêm mã (sửa bằng từ chối khi môi trường có biến nạp thư viện).

`lab/pqc-interop.sh` đối chiếu với thư viện `cryptography` của Python (bản cài
đặt độc lập): cùng seed ra cùng khóa công khai, Python xác minh chữ ký ML-DSA
của khien và ngược lại, khien giải đúng bản mã ML-KEM do Python đóng gói.

### Học thói quen exec (baseline)

`khien baseline learn` ghi lại trong một khoảng thời gian chương trình nào sinh
ra chương trình nào, dưới dạng cặp `cha -> con@nơi` (nơi: hệ thống, tạm, nhà,
memfd, khác). `khien baseline watch` báo cặp chưa từng gặp. Đây là đếm tần
suất, không phải học máy: không có mô hình thống kê, chỉ có danh sách cặp đã
thấy và một ngưỡng.

Hai cách bớt ồn. Tên mang hash và script của dpkg được gộp
(`build-script-build-1a2b…` thành `build-script-build-#`). Cha từng sinh từ 8
loại con trở lên (shell, make…) bị coi là đa dạng và bỏ qua ở chế độ thường;
`--strict` tắt bước này. `--only nginx,backupd` chỉ xét các dịch vụ được kê, và
với chúng mọi cặp mới đều báo. Chỉ báo, không chặn.

### Gác cửa: tuần tra, canh SSH, chuông báo, sổ trực

`guard` còn bốn việc của người gác, bật trong cấu hình (mẫu: `deploy/khien.toml`):

- **Tuần tra** (mặc định bật, 15 phút một lần): chụp cổng đang nghe kèm chương
  trình giữ cổng, file SUID, tài khoản, nhóm quản trị, khóa SSH, cron, unit
  systemd, ld.so.preload, module kernel; báo chỗ mới, mất, đổi so với lần trước.
  Chạy tay: `sudo khien patrol` (`--no-save` để chỉ xem).
- **Canh SSH** (`[sshguard]`): IP sai mật khẩu quá N lần trong cửa sổ thì báo.
  `block = true` và tắt `dry_run` thì chặn bằng nftables, tự gỡ sau `ban_s`
  giây. Máy mình và dải trong `allow` không bao giờ bị chặn; không dựng được
  bảng nft thì chỉ báo.
- **Chuông báo** (`[notify]`): mỗi sự kiện là một dòng JSON đưa vào stdin của
  lệnh bạn đặt (vd curl gửi Telegram), tối đa `max_per_hour` tin mỗi giờ.
- **Sổ trực**: mọi sự kiện ghi vào `state_dir/events.jsonl` (chỉ root đọc).
  `sudo khien report` tóm tắt 24 giờ qua.

`patrol` và `report` có `--json` để công cụ khác đọc được. `khien mcp` mở
máy chủ MCP chỉ đọc để trợ lý AI hỏi khien (vd `claude mcp add khien -- sudo
khien mcp`): có `khien_report` và `khien_patrol`, không có công cụ chặn hay diệt.

## Chạy

Cần Rust 1.75+. Biên dịch và chạy bộ chấm điểm:

```
cargo test --release
cargo clippy --release --all-targets -- -D warnings
cargo run --release --bin khien-bench
```

Chấm điểm các lớp nâng cao (detonation, honeytoken, honeypot, execgate,
vault). execgate và vault cần root; không có thì tự bỏ qua, không tính là trượt:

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
khien tripwire [đường-dẫn...]                      # canh file/thư mục trọng yếu
khien vault init <kho>                             # tạo kho (kèm mồi)
khien vault keygen <kho> <tên> --alg hybrid-sign   # ed25519|ml-dsa-65|hybrid-sign|hybrid-kem
khien vault sign <kho> <tên> <file>                # ký, ra <file>.sig
khien vault verify <khóa.pub> <file>               # xác minh
khien vault seal <khóa.pub> <vào> <ra>             # niêm phong (hybrid-kem)
khien vault open <kho> <tên> <vào> <ra>            # mở niêm phong
khien vault guard <kho> [--allow EXE] [--kill-on-decoy]  # canh kho
khien baseline learn / --secs 3600 --out m.json    # học thói quen exec
khien baseline watch / --model m.json [--strict]   # báo cặp cha->con lạ
khien simulate [--lab <thư-mục>] [kỹ-thuật...]    # sinh mẫu tấn công
khien setup --config <file>                        # chuẩn bị máy theo cấu hình (xem docs/thiet-ke.md)
khien guard --config <file>                        # chạy mọi lớp theo cấu hình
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

`khien-redteam` chấm năm lớp nâng cao, một lần chạy (có root):

| lớp        | kết quả                                                    |
|------------|------------------------------------------------------------|
| detonation | bắt payload EICAR trong RAM dù đĩa sạch, ~300 ms            |
| honeytoken | mồi dính, báo pid kẻ đọc trộm                               |
| honeypot   | ghi lại địa chỉ và byte dò quét                            |
| execgate   | chặn web-shell exec trước khi chạy (EPERM)                  |
| vault      | chặn đọc khóa trực tiếp, qua hardlink, đọc mồi; khien vẫn dùng được khóa |

Cả hai bộ chấm điểm thoát với mã khác 0 nếu có mục không đạt — dùng được trong
CI. (honeytoken ở chế độ thông báo có thể không kịp lấy pid của tiến trình sống
rất ngắn; chế độ `--block` giữ tiến trình lại nên lấy được.)

## Kết quả đo trên dữ liệu thật

Các số dưới đây không dùng mẫu do dự án tự viết. Mẫu mã độc thật thì chưa
đo: `lab/real-samples.sh` quét tĩnh (không chạy mẫu) một thư mục mẫu, dùng
trên máy ảo cô lập, không mạng; xem chú thích trong script.

**Báo nhầm trên phần mềm sạch.** Quét 83.685 file trong `/usr`, `/opt` và
toolchain Rust của máy phát triển. Bản đầu báo nhầm 539 file — toàn bộ do luật
entropy, vì nó đo cả file nên dính section debug nén hợp lệ và thư viện có bảng
dữ liệu lớn (bảng mã GB18030, dữ liệu giọng nói, hệ số lọc âm thanh). Sau khi
chuyển sang đo segment thực thi: 0 báo nhầm. Cùng lúc vẫn bắt 6/6 binary hệ
thống nén bằng UPX 4.2 và 2/2 mẫu UPX của Atomic Red Team (một mẫu bị sửa
header để né). Segment thực thi của binary sạch có entropy 5,5–6,3 bit/byte,
của binary UPX là 7,77–7,93.

**Tải làm việc bình thường.** Chạy `shield`, `execgate` và `tripwire` trong khi
build Rust, git, pip, npm, venv, gcc, `apt-get install`: 0 lần chặn hay diệt
nhầm, 1 cảnh báo. Cảnh báo đó là shell chạy file vừa biên dịch trong /tmp —
đúng điều luật `exec-from-temp` mô tả, nhưng với người lập trình là tiếng ồn,
nên luật này chỉ báo. Trước đó luật này còn kêu vì cargo chạy build-script
trong /tmp; đã thêm ngoại lệ cho công cụ build (chỉ được phép ở luật alert, vì
tên tiến trình cha giả mạo được).

**Atomic Red Team** (`lab/atomic-red-team.sh`). 33 lần chạy từ 24 bài Linux, đã
đọc từng lệnh trước khi chạy và loại các bài phá hủy (T1070.004 #8 là
`rm -rf /`) hoặc cần máy từ xa.

| nhóm                                   | trước khi sửa | sau khi sửa |
|----------------------------------------|---------------|-------------|
| bám trụ (cron, sudoers, ld.so.preload, authorized_keys) | 1/8 | 8/8 |
| khai thác qua web server               | 3/9           | 8/9         |
| binary nén (UPX)                       | 2/2           | 2/2         |
| chạy từ shell quản trị (curl \| bash, base64 \| bash, xóa file, ...) | 0/14 | 1/14 |

Nhóm cuối thấp là chủ ý: khien không coi người quản trị chạy script là tấn
công, nên kẻ đã có shell như vậy thì lớp hành vi gần như không thấy họ. Bài duy
nhất bị bắt là `insmod` (luật chỉ-báo nạp module kernel). Lọt ở nhóm web: `yes`
đốt CPU (chưa có luật về mức dùng tài nguyên). Nhóm web tăng nhờ ba việc:
`execgate` xét mọi lần exec nên không lọt tiến trình sống vài mili giây như
polling; luật mới cho công cụ có lối thoát ra shell (awk, find, xargs, vim…)
khi web server gọi thẳng; và luật xét cả tổ tiên, không chỉ cha trực tiếp. Cột
"trước khi sửa" đã bỏ các lần bắt do lỗi của chính bộ chạy thử (web server giả
đặt trong /tmp nên dính luật `exec-from-temp`).

**Đề lạ** (`lab/art-heldout.py`). Để tránh học tủ, cấu hình một máy
(`deploy/khien.toml`) được commit trước khi đọc lệnh của bài nào, rồi chạy
mọi bài Linux của 10 kỹ thuật (bám trụ, setuid, lục tìm bí mật), không sửa
luật. 52 bài chạy được, bỏ 4 bài cần systemd đang chạy, `at` hay wireguard.

| nhóm                                         | đề lạ  | sau khi sửa mồi |
|----------------------------------------------|--------|-----------------|
| bám trụ (rc.local, systemd, tài khoản, .bashrc, PAM) | 15/17 | 15/17   |
| setuid, capabilities                         | 2/7    | 2/7             |
| lục tìm bí mật (find + cat/cp)               | 1/28   | 4/28            |
| tổng                                         | 18/52  | 21/52           |

Lọt ở nhóm bám trụ: `/etc/rc.common` và `~/.shrc`, không có trong danh sách
canh. Nhóm setuid: chỉ đặt bit mà không chạy thì không lớp nào thấy. Nhóm lục
bí mật thấp vì các bài tìm đúng tên (`id_rsa`, `.git-credentials`, `.npmrc`,
`.kube/config`…) mà máy thử không có file nào như vậy: khóa thật tên
`id_ed25519`, mồi tên `id_rsa_backup`. Không có gì bị lấy, nhưng cũng không có
gì để báo. Sửa sau khi đo: thêm mồi mang đúng tên công cụ trộm hay tìm, trong
một thư mục phần mềm thật không đọc tới; nhóm này lên 4/28. Hai bài dùng
`rsync` không chạy thật vì máy thử không có rsync, vẫn tính là lọt. Cột thứ
hai là số sau khi đã nhìn đề, nên chỉ cột đầu là phép đo không học tủ.

**Học thói quen exec** (`lab/baseline-experiment.sh`). Học 200 giây trên máy có
một dịch vụ giả `backupd` chạy tar/gzip định kỳ, cộng tải làm việc A: 1.948 lần
exec, 24 chương trình cha. Sau đó đo báo nhầm trên hai tải bình thường khác — B,
và C gồm việc không có trong A (git clone, cargo doc, pip, make, apt cài lại
gói, node, xz…) — và đo phát hiện trên 9 kịch bản: 5 qua web server, 4 khi
`backupd` bị chiếm (tải payload, sinh shell, chạy file /tmp, gọi python).

| chế độ                   | báo nhầm B | báo nhầm C | phát hiện |
|--------------------------|------------|------------|-----------|
| thường                   | 5 cặp      | 3 cặp      | 6/9       |
| `--strict`               | 9 cặp      | 6 cặp      | 9/9       |
| `--only backupd,nginx`   | 0          | 0          | 9/9       |

Báo nhầm ở hai chế độ đầu đều là việc của người dùng: cargo sinh rustdoc,
dpkg chạy script cài gói, shell gọi xz. Chế độ `--only` bắt được cả `yes` đốt
CPU mà luật bỏ sót, vì web server lúc học chưa từng sinh tiến trình con nào.
Cách dùng hợp lý vì vậy là canh dịch vụ có hành vi ổn định (web server, daemon),
không canh phiên làm việc của người.

Cần đọc các số này dè dặt. Ngưỡng 8, cách gộp tên và chế độ `--only` được chọn
sau khi đã thấy kết quả trên B, và một phần sau một lần chạy C ở bản trước; bản
cuối học lại từ đầu nhưng C không còn là dữ liệu hoàn toàn chưa nhìn. 200 giây
là quá ngắn — máy thật cần học nhiều ngày để gặp cả việc chạy theo tuần, theo
tháng. Và học trên máy đã nhiễm thì học luôn thói xấu.

## Giới hạn

Đây chủ yếu là khiên luật: chính xác, giải thích được, nhưng kỹ thuật nào
chưa có luật thì không thấy. Lớp học thói quen exec bù được một phần cho các
dịch vụ có hành vi ổn định, nhưng nó chỉ đếm tần suất. Học máy thật cần dữ liệu
mã độc thật có nhãn, thứ dự án chưa có — và khien sẽ không được gắn nhãn thông
minh khi chưa phải.

Lằn ranh cố định: khien chỉ **tước vũ khí** (diệt, cách ly, vô hiệu, đánh lừa
trên sân nhà). Nó không **trưng dụng** — không chiếm mã độc rồi sai khiến,
không tự lan, không phản công, không xóa log máy người khác. Những việc đó
phạm pháp và thường trúng nạn nhân khác trong chuỗi, nên không nằm trong dự án.
Muốn truy chuỗi tấn công đa quốc gia thì gom bằng chứng đưa CERT/cơ quan chức
năng, nơi có thẩm quyền xuyên biên giới.

Lớp cổng exec và hộp cát cần quyền cao (CAP_SYS_ADMIN) và nên chạy trong môi
trường cô lập. Mẫu mô phỏng vô hại nhưng vẫn chỉ nên chạy trong lab.

eBPF LSM (`ebpf-lsm/`) chặn exec ngay tại kernel (cả memfd) và tự bảo vệ
khien: root không gửi được tín hiệu, không đọc được bộ nhớ hay environ của
khien, không gọi được `bpf()` để gỡ chương trình. Microvm phát triển ép
lockdown nên không nạp được; đã kiểm đầu-cuối trong máy ảo QEMU với kernel
Ubuntu 6.8 (`ebpf-lsm/vm-test.sh`): 6/6 phép thử đạt, `kill -9` từ shell root
bị từ chối. pid 1 (systemd) được chừa để máy còn tắt được. Root vẫn còn
đường đổi kernel hay tham số khởi động rồi khởi động lại.

## Về dự án

Dự án do Chill khởi xướng và dẫn dắt: ý tưởng gốc ("thay vì vá chưa xong thì tạo
khiên"), hướng nghiên cứu, các lằn ranh đạo đức (tước vũ khí chứ không trưng
dụng), và từng bước đẩy phạm vi — từ khiên hành vi, đánh lừa, tới hộp cát và
eBPF. Phần hiện thực mã nguồn do Claude (Claude Code) viết dưới sự điều hướng
đó. Mọi quyết định "làm gì, không làm gì" là của Chill.
