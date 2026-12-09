"""Đối chiếu khien với thư viện cryptography (Python) — bản cài đặt độc lập.
Dùng: pqc-interop.py <kho> <tên-ml-dsa> <tên-hybrid-kem> <file-văn-bản> <thư-mục-ra>
Khóa phải tạo bằng --plain để đọc được seed."""
import sys, os
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
vault, dsa_name, kem_name, doc, out = sys.argv[1:6]
CTX = b"khien-sig-v1"
def pub(name): return bytes.fromhex(open(f"{vault}/keys/{name}.pub").read().split()[3])
def seed(name):
    d = open(f"{vault}/keys/{name}.sec", "rb").read()
    assert d[:8] == b"KHIENSK1" and d[9] == 0, "cần khóa --plain"
    return d[10:]
ok = True
def check(label, cond):
    global ok; ok &= cond; print(("ĐÚNG " if cond else "SAI  ") + label)

# ML-DSA-65
sk = mldsa.MLDSA65PrivateKey.from_seed_bytes(seed(dsa_name))
check("ML-DSA: cùng seed -> cùng khóa công khai", sk.public_key().public_bytes_raw() == pub(dsa_name))
msg = open(doc, "rb").read()
sig = bytes.fromhex(open(doc + ".sig").read().split()[3])
try:
    mldsa.MLDSA65PublicKey.from_public_bytes(pub(dsa_name)).verify(sig, msg, CTX); v = True
except Exception: v = False
check("ML-DSA: Python xác minh được chữ ký khien tạo", v)
open(f"{out}/py.sig", "w").write(f"khien-sig v1 ml-dsa-65 {sk.sign(msg, CTX).hex()}\n")

# ML-KEM-768 (nửa sau của seed hybrid-kem)
ks = seed(kem_name)
dk = mlkem.MLKEM768PrivateKey.from_seed_bytes(ks[32:])
check("ML-KEM: cùng seed -> cùng khóa đóng gói", dk.public_key().public_bytes_raw() == pub(kem_name)[32:])
ss, ct = mlkem.MLKEM768PublicKey.from_public_bytes(pub(kem_name)[32:]).encapsulate()
open(f"{out}/py.ct", "wb").write(ct); open(f"{out}/py.ss", "wb").write(ss)
print("đã ghi py.sig (cho khien xác minh) và py.ct/py.ss (cho khien giải đóng gói)")
sys.exit(0 if ok else 1)
