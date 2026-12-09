#!/usr/bin/env bash
# Đối chiếu ML-DSA-65 và ML-KEM-768 của khien với một bản cài đặt độc lập
# (thư viện cryptography của Python, bản có mldsa/mlkem). Kiểm hai chiều:
# Python xác minh chữ ký khien, khien xác minh chữ ký Python; cùng seed ra
# cùng khóa công khai; khien giải đúng bản mã ML-KEM do Python đóng gói.
# Dùng: lab/pqc-interop.sh   (chạy từ thư mục khien/)
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build --release -q
K=target/release/khien
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
$K vault init "$W/kho" >/dev/null 2>&1
$K vault keygen "$W/kho" d --alg ml-dsa-65 --plain >/dev/null
$K vault keygen "$W/kho" k --alg hybrid-kem --plain >/dev/null
mkdir "$W/io"; echo "van ban doi chieu" > "$W/io/doc"
$K vault sign "$W/kho" d "$W/io/doc" >/dev/null
python3 -I lab/pqc-interop.py "$W/kho" d k "$W/io/doc" "$W/io"
echo -n "ĐÚNG ML-DSA: khien xác minh chữ ký Python tạo: "; $K vault verify "$W/kho/keys/d.pub" "$W/io/doc" --sig "$W/io/py.sig"
cp "$W/kho/keys/k.sec" "$W/io/k.sec"
# Lưu kết quả trước rồi mới tìm: grep -q đóng ống sớm, cargo nhận SIGPIPE
# và pipefail sẽ báo thất bại giả.
res=$(KHIEN_INTEROP="$W/io" cargo test --release -q interop -- --ignored 2>&1 || true)
grep -q "ok. 1 passed" <<<"$res" \
  && echo "ĐÚNG ML-KEM: khien giải đúng bản mã Python đóng gói" \
  || { echo "SAI  ML-KEM: khien giải không khớp"; exit 1; }
