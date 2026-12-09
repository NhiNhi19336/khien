#!/usr/bin/env bash
# Đo khien trên mẫu mã độc Linux thật — CHỈ quét tĩnh, không bao giờ chạy mẫu.
#
# Chỉ dùng trên máy ảo cô lập, dựng riêng cho việc này:
#   - không mạng (hoặc chỉ mạng nội bộ của máy ảo), không thư mục dùng chung
#     với máy thật, không khóa SSH hay token nào trong máy;
#   - chụp snapshot trước, xóa cả máy ảo sau khi xong.
# Mẫu: tải bộ ELF Linux từ MalwareBazaar (bazaar.abuse.ch, cần API key của
# bạn), giải nén bằng mật khẩu "infected" vào một thư mục riêng ngay trong máy
# ảo. Không giải nén ra máy thật.
#
# Dùng: lab/real-samples.sh <khien> <thư-mục-mẫu> [<thư-mục-sạch>]
# In tỉ lệ phát hiện trên mẫu độc, và (nếu có) tỉ lệ báo nhầm trên mẫu sạch
# cùng loại (vd /usr/bin) để hai con số đi cùng nhau.
set -euo pipefail
K=$1 BAD=$2 GOOD=${3:-}

rate() { # $1 = thư mục; in "gắn cờ/tổng"
  "$K" scan "$1" 2>&1 >/dev/null | awk '/^quét /{print $4 "/" $2}'
}

# Bảo hiểm: không file nào trong thư mục mẫu được có quyền chạy.
find "$BAD" -type f -perm /111 -exec chmod a-x {} +

echo "mẫu độc bị gắn cờ: $(rate "$BAD")"
[ -n "$GOOD" ] && echo "mẫu sạch bị báo nhầm: $(rate "$GOOD")"
echo "chi tiết từng file: $K scan --json $BAD"
