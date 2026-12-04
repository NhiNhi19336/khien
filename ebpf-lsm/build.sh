#!/usr/bin/env bash
# Build chương trình eBPF LSM rồi bộ nạp.
# Cần: clang (target bpf), llvm-strip, Rust, và /sys/kernel/btf/vmlinux.
set -euo pipefail
cd "$(dirname "$0")"

# 1) Biên dịch chương trình eBPF. -g sinh BTF; sau đó bỏ DWARF, chỉ giữ BTF
#    (aya/parser ELF nghẹn với các section .debug_*).
clang -O2 -g -target bpf -mcpu=v3 -c exec_lsm.bpf.c -o exec_lsm.bpf.o
llvm-strip --strip-debug --keep-section=.BTF --keep-section=.BTF.ext exec_lsm.bpf.o
echo "đã build exec_lsm.bpf.o"

# 2) Build bộ nạp.
cargo build --release
echo "đã build bộ nạp: target/release/khien-ebpf-lsm"
echo
echo "Chạy (cần root, và host KHÔNG bật kernel lockdown integrity/confidentiality):"
echo "  sudo ./target/release/khien-ebpf-lsm   # chạy từ thư mục này để thấy exec_lsm.bpf.o"
