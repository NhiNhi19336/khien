#!/usr/bin/env bash
# Chạy lab khien trong container cô lập.
#
# --pids-limit chặn fork bomb ở mức hạ tầng: dù code trong container có lỗi
# đẻ tiến trình vô hạn, container cũng không đốt được máy thật. Đây là bài học
# rút ra khi tự làm máy quá tải lúc phát triển.
#
# --network none: lab không cần mạng, cắt luôn cho chắc.
# --read-only + tmpfs: hệ tập tin gốc chỉ đọc, chỉ /tmp ghi được.
set -euo pipefail
cd "$(dirname "$0")"

IMAGE=khien-lab
docker build -t "$IMAGE" .

echo
echo ">>> chấm điểm khien trong container cô lập"
docker run --rm \
  --pids-limit 256 \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,exec,nosuid,size=64m \
  --tmpfs /home/blue:rw,nosuid,size=16m \
  --security-opt no-new-privileges \
  "$IMAGE"
