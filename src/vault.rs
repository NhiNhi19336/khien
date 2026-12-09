//! Kho khóa (vault): tạo, cất và canh khóa bí mật trên máy mình.
//!
//! Ba việc, theo đúng tinh thần của khien (khiên đứng yên trên sân nhà):
//! 1. Tạo khóa theo chuẩn: Ed25519, ML-DSA-65 (FIPS 204, ký số hậu lượng tử),
//!    và hai dạng lai (hybrid) cho giai đoạn chuyển tiếp: ký Ed25519 + ML-DSA,
//!    trao đổi khóa X25519 + ML-KEM-768 (FIPS 203). Dạng lai chỉ bị phá khi
//!    *cả hai* thuật toán cùng bị phá.
//! 2. Cất khóa: chỉ lưu seed, mã hóa trên đĩa bằng Argon2id + XChaCha20-Poly1305.
//! 3. Canh khóa (`guard`): fanotify FAN_OPEN_PERM — chỉ chương trình trong danh
//!    sách cho phép được mở file khóa; kèm mồi nhử, ai đọc mồi là bị chặn và lộ.
//!
//! Mật mã lấy nguyên từ RustCrypto/dalek; ở đây chỉ ghép lại. ml-kem và ml-dsa
//! tự ghi trong README là chưa được kiểm toán độc lập.

use crate::fan::{self, Fanotify};
use crate::{honeytoken, proc};
use anyhow::{anyhow, bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

type Secret = Zeroizing<Vec<u8>>;

const SEC_MAGIC: &[u8; 8] = b"KHIENSK1";
const SEAL_MAGIC: &[u8; 10] = b"KHIENSEAL1";
const SIG_CTX: &[u8] = b"khien-sig-v1";
const SEAL_INFO: &[u8] = b"khien-seal-v1";
const MANIFEST: &str = "vault.toml";
const KEYS: &str = "keys";
/// Argon2id: 64 MiB, 3 vòng, 1 luồng (mức khuyến nghị thứ hai của RFC 9106).
const ARGON_M_KIB: u32 = 64 * 1024;
const ARGON_T: u32 = 3;

// ---------------------------------------------------------------------------
// Thuật toán

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Alg {
    Ed25519,
    MlDsa65,
    HybridSign,
    HybridKem,
}

impl Alg {
    pub const ALL: [Alg; 4] = [Alg::Ed25519, Alg::MlDsa65, Alg::HybridSign, Alg::HybridKem];

    pub fn name(self) -> &'static str {
        match self {
            Alg::Ed25519 => "ed25519",
            Alg::MlDsa65 => "ml-dsa-65",
            Alg::HybridSign => "hybrid-sign",
            Alg::HybridKem => "hybrid-kem",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        Alg::ALL
            .into_iter()
            .find(|a| a.name() == s)
            .ok_or_else(|| anyhow!("thuật toán lạ: {s} (có: ed25519, ml-dsa-65, hybrid-sign, hybrid-kem)"))
    }

    fn id(self) -> u8 {
        match self {
            Alg::Ed25519 => 1,
            Alg::MlDsa65 => 2,
            Alg::HybridSign => 3,
            Alg::HybridKem => 4,
        }
    }

    /// Độ dài seed bí mật.
    fn seed_len(self) -> usize {
        match self {
            Alg::Ed25519 | Alg::MlDsa65 => 32,
            Alg::HybridSign => 64,
            Alg::HybridKem => 32 + 64,
        }
    }

    pub fn can_sign(self) -> bool {
        matches!(self, Alg::Ed25519 | Alg::MlDsa65 | Alg::HybridSign)
    }

    pub fn is_post_quantum(self) -> bool {
        !matches!(self, Alg::Ed25519)
    }
}

fn random(n: usize) -> Result<Secret> {
    let mut v = Zeroizing::new(vec![0u8; n]);
    getrandom::fill(&mut v).map_err(|e| anyhow!("getrandom: {e}"))?;
    Ok(v)
}

fn arr32(b: &[u8]) -> Result<[u8; 32]> {
    b.try_into().map_err(|_| anyhow!("cần 32 byte, có {}", b.len()))
}

// --- Ed25519

fn ed_public(seed: &[u8]) -> Result<Vec<u8>> {
    let sk = ed25519_dalek::SigningKey::from_bytes(&arr32(seed)?);
    Ok(sk.verifying_key().to_bytes().to_vec())
}

fn ed_sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(&arr32(seed)?);
    Ok(sk.sign(&ed_message(msg)).to_bytes().to_vec())
}

fn ed_verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let (Ok(pk), Ok(sig)) = (arr32(public), <[u8; 64]>::try_from(sig)) else { return false };
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(&pk) else { return false };
    vk.verify_strict(&ed_message(msg), &ed25519_dalek::Signature::from_bytes(&sig)).is_ok()
}

/// Ed25519 không có tham số ngữ cảnh như ML-DSA; tách miền bằng tiền tố.
fn ed_message(msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_CTX.len() + 1 + msg.len());
    m.extend_from_slice(SIG_CTX);
    m.push(0);
    m.extend_from_slice(msg);
    m
}

// --- ML-DSA-65

type Dsa = ml_dsa::MlDsa65;

fn dsa_key(seed: &[u8]) -> Result<ml_dsa::SigningKey<Dsa>> {
    Ok(ml_dsa::SigningKey::<Dsa>::from_seed(&arr32(seed)?.into()))
}

fn dsa_public(seed: &[u8]) -> Result<Vec<u8>> {
    use ml_dsa::signature::Keypair;
    Ok(dsa_key(seed)?.verifying_key().encode().to_vec())
}

fn dsa_sign(seed: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let sig = dsa_key(seed)?
        .expanded_key()
        .sign_deterministic(msg, SIG_CTX)
        .map_err(|_| anyhow!("ML-DSA ký thất bại"))?;
    Ok(sig.encode().to_vec())
}

fn dsa_verify(public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    let Ok(enc) = ml_dsa::EncodedVerifyingKey::<Dsa>::try_from(public) else { return false };
    let vk = ml_dsa::VerifyingKey::<Dsa>::decode(&enc);
    let Ok(sig) = ml_dsa::Signature::<Dsa>::try_from(sig) else { return false };
    vk.verify_with_context(msg, SIG_CTX, &sig)
}

const ED_PK: usize = 32;
const ED_SIG: usize = 64;

// --- X25519 + ML-KEM-768

type MlKem = ml_kem::MlKem768;
type KemDk = ml_kem::DecapsulationKey<MlKem>;
type KemEk = ml_kem::EncapsulationKey<MlKem>;
const X_PK: usize = 32;

fn kem_dk(seed: &[u8]) -> Result<KemDk> {
    let s: [u8; 64] = seed.try_into().map_err(|_| anyhow!("seed ML-KEM cần 64 byte"))?;
    Ok(KemDk::from_seed(s.into()))
}

fn kem_public(seed: &[u8]) -> Result<Vec<u8>> {
    use ml_kem::KeyExport;
    let x = x25519_dalek::StaticSecret::from(arr32(&seed[..32])?);
    let mut out = x25519_dalek::PublicKey::from(&x).as_bytes().to_vec();
    out.extend_from_slice(&kem_dk(&seed[32..])?.encapsulation_key().to_bytes());
    Ok(out)
}

/// Gộp hai bí mật chung thành khóa đối xứng, ràng buộc cả bản mã lẫn khóa
/// công khai của người nhận (theo cách các bộ ghép lai như X-Wing làm).
fn combine(ss_kem: &[u8], ss_x: &[u8], eph: &[u8], kem_ct: &[u8], recipient: &[u8]) -> Result<Secret> {
    use sha2::Digest;
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(ss_kem);
    ikm.extend_from_slice(ss_x);
    let mut info = SEAL_INFO.to_vec();
    info.extend_from_slice(eph);
    info.extend_from_slice(&sha2::Sha256::digest(kem_ct));
    info.extend_from_slice(&sha2::Sha256::digest(recipient));
    let mut okm = Zeroizing::new(vec![0u8; 32]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, &ikm)
        .expand(&info, &mut okm)
        .map_err(|_| anyhow!("hkdf"))?;
    Ok(okm)
}

fn x_shared(secret: &x25519_dalek::StaticSecret, public: &[u8]) -> Result<Secret> {
    let ss = secret.diffie_hellman(&x25519_dalek::PublicKey::from(arr32(public)?));
    // Điểm bậc thấp cho bí mật chung toàn 0: từ chối.
    ensure!(ss.was_contributory(), "khóa X25519 không hợp lệ (điểm bậc thấp)");
    Ok(Zeroizing::new(ss.as_bytes().to_vec()))
}

/// Niêm phong dữ liệu cho người giữ khóa hybrid-kem.
pub fn seal(recipient_public: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use ml_kem::kem::Encapsulate;
    ensure!(recipient_public.len() > X_PK, "khóa công khai hybrid-kem quá ngắn");
    let (rx, rk) = recipient_public.split_at(X_PK);
    let ek_bytes = ml_kem::array::Array::try_from(rk).map_err(|_| anyhow!("khóa ML-KEM sai độ dài"))?;
    let ek = KemEk::new(&ek_bytes).map_err(|_| anyhow!("khóa ML-KEM không hợp lệ"))?;
    let (kem_ct, ss_kem) = ek.encapsulate();

    let eph = x25519_dalek::StaticSecret::from(arr32(&random(32)?)?);
    let eph_pub = x25519_dalek::PublicKey::from(&eph).as_bytes().to_vec();
    let ss_x = x_shared(&eph, rx)?;
    let key = combine(&ss_kem, &ss_x, &eph_pub, &kem_ct, recipient_public)?;

    let mut out = SEAL_MAGIC.to_vec();
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&kem_ct);
    let header_len = out.len();
    let body = aead_seal(&key, &out[..header_len], plaintext)?;
    out.extend_from_slice(&body);
    Ok(out)
}

/// Mở dữ liệu đã niêm phong bằng seed hybrid-kem.
pub fn unseal(seed: &[u8], sealed: &[u8]) -> Result<Secret> {
    use ml_kem::kem::Decapsulate;
    let ct_len = 1088; // ML-KEM-768
    let header_len = SEAL_MAGIC.len() + X_PK + ct_len;
    ensure!(sealed.len() > header_len && sealed.starts_with(SEAL_MAGIC), "không phải file khien seal");
    let eph_pub = &sealed[SEAL_MAGIC.len()..SEAL_MAGIC.len() + X_PK];
    let kem_ct = &sealed[SEAL_MAGIC.len() + X_PK..header_len];
    let dk = kem_dk(&seed[32..])?;
    let ct = ml_kem::array::Array::try_from(kem_ct).map_err(|_| anyhow!("bản mã ML-KEM sai độ dài"))?;
    let ss_kem = dk.decapsulate(&ct);
    let x = x25519_dalek::StaticSecret::from(arr32(&seed[..32])?);
    let ss_x = x_shared(&x, eph_pub)?;
    let recipient = kem_public(seed)?;
    let key = combine(&ss_kem, &ss_x, eph_pub, kem_ct, &recipient)?;
    aead_open(&key, &sealed[..header_len], &sealed[header_len..])
}

// --- AEAD: XChaCha20-Poly1305, nonce ngẫu nhiên 24 byte đứng đầu bản mã.

fn aead_seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("khóa AEAD"))?;
    let nonce = random(24)?;
    let n = chacha20poly1305::XNonce::try_from(&nonce[..]).map_err(|_| anyhow!("nonce"))?;
    let ct = c.encrypt(&n, Payload { msg: plaintext, aad }).map_err(|_| anyhow!("mã hóa thất bại"))?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&ct);
    Ok(out)
}

fn aead_open(key: &[u8], aad: &[u8], data: &[u8]) -> Result<Secret> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    ensure!(data.len() >= 24 + 16, "bản mã quá ngắn");
    let c = chacha20poly1305::XChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("khóa AEAD"))?;
    let n = chacha20poly1305::XNonce::try_from(&data[..24]).map_err(|_| anyhow!("nonce"))?;
    let pt = c
        .decrypt(&n, Payload { msg: &data[24..], aad })
        .map_err(|_| anyhow!("giải mã thất bại: sai mật khẩu, sai khóa, hoặc dữ liệu bị sửa"))?;
    Ok(Zeroizing::new(pt))
}

fn derive_pass_key(pass: &[u8], salt: &[u8]) -> Result<Secret> {
    let params = argon2::Params::new(ARGON_M_KIB, ARGON_T, 1, Some(32)).map_err(|e| anyhow!("argon2: {e}"))?;
    let a = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new(vec![0u8; 32]);
    a.hash_password_into(pass, salt, &mut out).map_err(|e| anyhow!("argon2: {e}"))?;
    Ok(out)
}

// ---------------------------------------------------------------------------
// Khóa: seed, khóa công khai, ký, xác minh

pub fn public_from_seed(alg: Alg, seed: &[u8]) -> Result<Vec<u8>> {
    ensure!(seed.len() == alg.seed_len(), "seed {} cần {} byte", alg.name(), alg.seed_len());
    match alg {
        Alg::Ed25519 => ed_public(seed),
        Alg::MlDsa65 => dsa_public(seed),
        Alg::HybridSign => {
            let mut p = ed_public(&seed[..32])?;
            p.extend(dsa_public(&seed[32..])?);
            Ok(p)
        }
        Alg::HybridKem => kem_public(seed),
    }
}

pub fn sign(alg: Alg, seed: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    match alg {
        Alg::Ed25519 => ed_sign(seed, msg),
        Alg::MlDsa65 => dsa_sign(seed, msg),
        Alg::HybridSign => {
            let mut s = ed_sign(&seed[..32], msg)?;
            s.extend(dsa_sign(&seed[32..], msg)?);
            Ok(s)
        }
        Alg::HybridKem => bail!("hybrid-kem dùng để niêm phong, không ký được"),
    }
}

/// Chữ ký lai chỉ hợp lệ khi *cả hai* phần hợp lệ.
pub fn verify(alg: Alg, public: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    match alg {
        Alg::Ed25519 => ed_verify(public, msg, sig),
        Alg::MlDsa65 => dsa_verify(public, msg, sig),
        Alg::HybridSign => {
            if public.len() <= ED_PK || sig.len() <= ED_SIG {
                return false;
            }
            ed_verify(&public[..ED_PK], msg, &sig[..ED_SIG]) && dsa_verify(&public[ED_PK..], msg, &sig[ED_SIG..])
        }
        Alg::HybridKem => false,
    }
}

// ---------------------------------------------------------------------------
// Định dạng file

/// File bí mật: MAGIC | alg | cờ (1 = mã hóa) | [salt 16 | nonce+bản mã] hoặc seed.
/// AAD gồm cả phần đầu lẫn tên khóa: đổi tên hay đổi thuật toán là giải mã hỏng.
fn encode_secret(name: &str, alg: Alg, seed: &[u8], pass: Option<&[u8]>) -> Result<Vec<u8>> {
    let mut out = SEC_MAGIC.to_vec();
    out.push(alg.id());
    out.push(pass.is_some() as u8);
    match pass {
        Some(p) => {
            let salt = random(16)?;
            let key = derive_pass_key(p, &salt)?;
            out.extend_from_slice(&salt);
            let aad = secret_aad(&out[..10], name);
            out.extend(aead_seal(&key, &aad, seed)?);
        }
        None => out.extend_from_slice(seed),
    }
    Ok(out)
}

fn secret_aad(header: &[u8], name: &str) -> Vec<u8> {
    let mut a = header.to_vec();
    a.extend_from_slice(name.as_bytes());
    a
}

fn decode_secret(name: &str, data: &[u8], pass: Option<&[u8]>) -> Result<(Alg, Secret)> {
    ensure!(data.len() > 10 && data.starts_with(SEC_MAGIC), "không phải file khóa khien");
    let alg = Alg::ALL.into_iter().find(|a| a.id() == data[8]).ok_or_else(|| anyhow!("thuật toán lạ"))?;
    let seed = if data[9] == 1 {
        let pass = pass.ok_or_else(|| anyhow!("khóa {name} được mã hóa: cần mật khẩu (KHIEN_VAULT_PASS hoặc --pass-file)"))?;
        ensure!(data.len() > 26, "file khóa hỏng");
        let key = derive_pass_key(pass, &data[10..26])?;
        aead_open(&key, &secret_aad(&data[..10], name), &data[26..])?
    } else {
        Zeroizing::new(data[10..].to_vec())
    };
    ensure!(seed.len() == alg.seed_len(), "seed sai độ dài");
    Ok((alg, seed))
}

/// Khóa công khai: một dòng chữ, chia sẻ thoải mái.
fn encode_public(alg: Alg, public: &[u8]) -> String {
    format!("khien-pub v1 {} {}\n", alg.name(), hex(public))
}

pub fn decode_public(text: &str) -> Result<(Alg, Vec<u8>)> {
    let f: Vec<&str> = text.split_whitespace().collect();
    ensure!(f.len() == 4 && f[0] == "khien-pub" && f[1] == "v1", "không phải khóa công khai khien");
    Ok((Alg::parse(f[2])?, unhex(f[3])?))
}

fn encode_sig(alg: Alg, sig: &[u8]) -> String {
    format!("khien-sig v1 {} {}\n", alg.name(), hex(sig))
}

pub fn decode_sig(text: &str) -> Result<(Alg, Vec<u8>)> {
    let f: Vec<&str> = text.split_whitespace().collect();
    ensure!(f.len() == 4 && f[0] == "khien-sig" && f[1] == "v1", "không phải chữ ký khien");
    Ok((Alg::parse(f[2])?, unhex(f[3])?))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    // Kiểm ASCII trước: cắt chuỗi theo byte ở giữa ký tự nhiều byte sẽ panic.
    ensure!(s.is_ascii() && s.len().is_multiple_of(2), "hex hỏng");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).context("hex hỏng")).collect()
}

// ---------------------------------------------------------------------------
// Kho trên đĩa

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Manifest {
    pub version: u32,
    #[serde(default)]
    pub key: Vec<KeyEntry>,
    #[serde(default)]
    pub decoy: Vec<DecoyEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyEntry {
    pub name: String,
    pub alg: String,
    pub created_unix: u64,
    pub encrypted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecoyEntry {
    pub file: String,
    pub kind: String,
    pub canary: String,
}

pub struct Vault {
    pub dir: PathBuf,
}

fn valid_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 64 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// Ghi file mới với quyền cho trước ngay từ lúc tạo (không có khe hở quyền
/// rộng), không ghi đè file đã có.
fn write_new(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .with_context(|| format!("tạo {} (đã tồn tại?)", path.display()))?;
    f.write_all(data)?;
    f.sync_all()?;
    Ok(())
}

/// Ghi đè an toàn: file tạm cùng thư mục rồi đổi tên.
fn write_replace(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let tmp = path.with_extension(format!("tmp{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    write_new(&tmp, data, mode)?;
    fs::rename(&tmp, path)?;
    Ok(())
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Vault {
    /// Tạo kho mới: thư mục 0700, thư mục khóa, bản kê, và mồi nhử.
    pub fn init(dir: &Path) -> Result<Self> {
        ensure!(!dir.join(MANIFEST).exists(), "{} đã là một kho", dir.display());
        fs::create_dir_all(dir.join(KEYS))?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
        fs::set_permissions(dir.join(KEYS), fs::Permissions::from_mode(0o700))?;
        let mut m = Manifest { version: 1, ..Default::default() };
        // Mồi trông như bí mật nằm ngay gốc kho — chỗ kẻ dò tìm nhìn đầu tiên.
        for kind in honeytoken::KINDS {
            let d = honeytoken::make_decoy(dir, kind)?;
            let file = d.path.file_name().unwrap_or_default().to_string_lossy().into_owned();
            m.decoy.push(DecoyEntry { file, kind: d.kind, canary: d.canary });
        }
        let v = Self { dir: dir.to_path_buf() };
        v.save(&m)?;
        Ok(v)
    }

    pub fn open(dir: &Path) -> Result<Self> {
        ensure!(dir.join(MANIFEST).is_file(), "{} không phải kho khien (thiếu {MANIFEST})", dir.display());
        Ok(Self { dir: dir.to_path_buf() })
    }

    pub fn manifest(&self) -> Result<Manifest> {
        let t = fs::read_to_string(self.dir.join(MANIFEST))?;
        toml::from_str(&t).context("vault.toml hỏng")
    }

    fn save(&self, m: &Manifest) -> Result<()> {
        write_replace(&self.dir.join(MANIFEST), toml::to_string_pretty(m)?.as_bytes(), 0o600)
    }

    pub fn secret_path(&self, name: &str) -> PathBuf {
        self.dir.join(KEYS).join(format!("{name}.sec"))
    }

    pub fn public_path(&self, name: &str) -> PathBuf {
        self.dir.join(KEYS).join(format!("{name}.pub"))
    }

    pub fn keygen(&self, name: &str, alg: Alg, pass: Option<&[u8]>) -> Result<PathBuf> {
        ensure!(valid_name(name), "tên khóa chỉ gồm chữ, số, - và _ (tối đa 64)");
        let mut m = self.manifest()?;
        ensure!(!m.key.iter().any(|k| k.name == name), "đã có khóa tên {name}");
        let seed = random(alg.seed_len())?;
        let public = public_from_seed(alg, &seed)?;
        write_new(&self.secret_path(name), &encode_secret(name, alg, &seed, pass)?, 0o600)?;
        write_new(&self.public_path(name), encode_public(alg, &public).as_bytes(), 0o644)?;
        m.key.push(KeyEntry { name: name.into(), alg: alg.name().into(), created_unix: now(), encrypted: pass.is_some() });
        self.save(&m)?;
        Ok(self.public_path(name))
    }

    pub fn load_secret(&self, name: &str, pass: Option<&[u8]>) -> Result<(Alg, Secret)> {
        ensure!(valid_name(name), "tên khóa không hợp lệ");
        let data = Zeroizing::new(fs::read(self.secret_path(name)).with_context(|| format!("không đọc được khóa {name}"))?);
        decode_secret(name, &data, pass)
    }

    pub fn sign_file(&self, name: &str, file: &Path, pass: Option<&[u8]>) -> Result<String> {
        let (alg, seed) = self.load_secret(name, pass)?;
        ensure!(alg.can_sign(), "khóa {name} ({}) không dùng để ký", alg.name());
        let msg = fs::read(file)?;
        Ok(encode_sig(alg, &sign(alg, &seed, &msg)?))
    }

    pub fn unseal_file(&self, name: &str, sealed: &[u8], pass: Option<&[u8]>) -> Result<Secret> {
        let (alg, seed) = self.load_secret(name, pass)?;
        ensure!(alg == Alg::HybridKem, "khóa {name} ({}) không mở niêm phong được", alg.name());
        unseal(&seed, sealed)
    }
}

/// Mật khẩu lấy từ --pass-file hoặc biến KHIEN_VAULT_PASS. File được khuyên
/// dùng hơn: biến môi trường đọc được qua /proc/<pid>/environ bởi tiến
/// trình cùng người dùng.
pub fn read_pass(pass_file: Option<&Path>) -> Result<Option<Secret>> {
    if let Some(p) = pass_file {
        let mut s = Zeroizing::new(fs::read(p).with_context(|| format!("đọc {}", p.display()))?);
        while s.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
            s.pop();
        }
        ensure!(!s.is_empty(), "file mật khẩu rỗng");
        return Ok(Some(s));
    }
    Ok(std::env::var_os("KHIEN_VAULT_PASS").map(|v| Zeroizing::new(v.into_encoded_bytes())))
}

// ---------------------------------------------------------------------------
// Canh kho

#[derive(Debug, Clone, Serialize)]
pub struct Access {
    pub path: PathBuf,
    /// "mồi" hoặc "khóa"
    pub target: &'static str,
    pub denied: bool,
    pub process: Option<proc::ProcInfo>,
}

pub struct GuardConfig {
    /// Chương trình được mở khóa (đường dẫn exe). Luôn gồm chính khien.
    pub allow: Vec<PathBuf>,
    pub dry_run: bool,
    /// Diệt tiến trình chạm vào mồi. Mồi không có lý do hợp lệ để đọc.
    pub kill_on_decoy: bool,
}

/// Phân loại một đường dẫn trong kho.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    Decoy,
    Guarded,
    Free,
}

struct Layout {
    decoys: HashSet<PathBuf>,
    keys_dir: PathBuf,
    manifest: PathBuf,
}

impl Layout {
    fn kind(&self, p: &Path) -> Kind {
        if self.decoys.contains(p) {
            Kind::Decoy
        } else if p == self.manifest
            || (p.parent() == Some(self.keys_dir.as_path()) && p.extension().is_some_and(|e| e == "sec"))
        {
            Kind::Guarded
        } else {
            Kind::Free
        }
    }
}

/// Biến môi trường nạp mã lạ vào tiến trình. Chương trình được phép mà chạy
/// với chúng thì coi như không được phép: kẻ tấn công dùng chúng để chạy mã
/// của mình bên trong một exe hợp lệ.
const LOADER_ENV: &[&[u8]] = &[b"LD_PRELOAD=", b"LD_LIBRARY_PATH=", b"LD_AUDIT="];

fn has_loader_env(pid: i32) -> bool {
    match fs::read(format!("/proc/{pid}/environ")) {
        Ok(env) => env.split(|&b| b == 0).any(|kv| LOADER_ENV.iter().any(|p| kv.starts_with(p))),
        // Không đọc được thì không tin.
        Err(_) => true,
    }
}

type InodeKey = (u64, u64);

fn inode_of_fd(fd: i32) -> Option<InodeKey> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd, &mut st) } == 0).then_some((st.st_dev, st.st_ino))
}

fn inode_of(p: &Path) -> Option<InodeKey> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| (m.dev(), m.ino()))
}

/// Đánh dấu inode từng file được canh. Dấu trên inode đi theo file dù nó bị
/// đổi tên, dời chỗ hay có thêm hardlink — canh theo thư mục thì lọt cả ba
/// (đã thử: đọc qua hardlink ở /tmp không sinh sự kiện trên thư mục kho).
fn mark_inodes(fa: &Fanotify, layout: &Layout) -> std::collections::HashMap<InodeKey, Kind> {
    let mut map = std::collections::HashMap::new();
    let mut files: Vec<PathBuf> = layout.decoys.iter().cloned().collect();
    files.push(layout.manifest.clone());
    if let Ok(rd) = fs::read_dir(&layout.keys_dir) {
        files.extend(rd.filter_map(|e| Some(e.ok()?.path())));
    }
    for f in files {
        let kind = layout.kind(&f);
        if kind == Kind::Free {
            continue;
        }
        if let (Some(ino), Ok(())) = (inode_of(&f), fa.mark(libc::FAN_MARK_ADD, libc::FAN_OPEN_PERM, &f)) {
            map.insert(ino, kind);
        }
    }
    map
}

/// Canh kho tới khi `stop` bật. FAN_OPEN_PERM giữ tiến trình đang mở file
/// lại cho tới khi khien trả lời, nên luôn biết đủ danh tính và chặn được
/// ngay thao tác đọc.
pub fn guard(
    v: &Vault,
    cfg: &GuardConfig,
    stop: &std::sync::atomic::AtomicBool,
    mut on_access: impl FnMut(&Access),
) -> Result<()> {
    use std::sync::atomic::Ordering;
    let dir = v.dir.canonicalize()?;
    let m = v.manifest()?;
    let layout = Layout {
        decoys: m.decoy.iter().map(|d| dir.join(&d.file)).collect(),
        keys_dir: dir.join(KEYS),
        manifest: dir.join(MANIFEST),
    };
    let mut allow: HashSet<PathBuf> = cfg.allow.iter().filter_map(|p| p.canonicalize().ok()).collect();
    if let Ok(me) = std::env::current_exe().and_then(|p| p.canonicalize()) {
        allow.insert(me);
    }
    let fa = Fanotify::init(true)?;
    // Dấu thư mục: bắt file mới tạo sau khi guard chạy (khóa mới).
    let mask = libc::FAN_OPEN_PERM | libc::FAN_EVENT_ON_CHILD;
    fa.mark(libc::FAN_MARK_ADD, mask, &dir)?;
    fa.mark(libc::FAN_MARK_ADD, mask, &layout.keys_dir)?;
    // Dấu inode: bắt mọi đường vòng qua tên khác.
    let mut inodes = mark_inodes(&fa, &layout);
    let self_pid = std::process::id() as i32;
    while !stop.load(Ordering::Relaxed) {
        if !fa.wait(200)? {
            continue;
        }
        for ev in fa.read()? {
            let path = ev.path().unwrap_or_default();
            // Phân loại theo inode trước, đường dẫn sau (khóa mới chưa có
            // trong bảng inode thì nhận qua đường dẫn, rồi đánh dấu thêm).
            let by_path = layout.kind(&path);
            let kind = match inode_of_fd(ev.fd).and_then(|i| inodes.remove(&i).map(|k| (i, k))) {
                Some((i, k)) => {
                    inodes.insert(i, k);
                    k
                }
                None => {
                    if by_path == Kind::Guarded {
                        inodes = mark_inodes(&fa, &layout);
                    }
                    by_path
                }
            };
            let mut process = None;
            let deny = if ev.pid == self_pid || kind == Kind::Free {
                false
            } else {
                process = proc::read(ev.pid);
                match kind {
                    Kind::Decoy => true,
                    _ => {
                        let exe = process.as_ref().and_then(|p| p.exe.as_ref()).map(PathBuf::from);
                        !exe.is_some_and(|e| allow.contains(&e)) || has_loader_env(ev.pid)
                    }
                }
            };
            // Trả lời trước, rồi mới báo: tiến trình đang bị giữ lại.
            let _ = fa.respond(&ev, !deny || cfg.dry_run);
            fan::close_event(&ev);
            if deny {
                if kind == Kind::Decoy && cfg.kill_on_decoy && !cfg.dry_run {
                    unsafe { libc::kill(ev.pid, libc::SIGKILL) };
                }
                on_access(&Access {
                    path,
                    target: if kind == Kind::Decoy { "mồi" } else { "khóa" },
                    denied: !cfg.dry_run,
                    process,
                });
            }
        }
    }
    Ok(())
}

pub fn print_access(a: &Access, json: bool) {
    if json {
        if let Ok(s) = serde_json::to_string(a) {
            println!("{s}");
        }
        return;
    }
    let who = a
        .process
        .as_ref()
        .map(|p| format!("pid={} exe={} parent={} cmd={:?}", p.pid, p.exe.as_deref().unwrap_or("?"), p.parent_comm, p.cmdline))
        .unwrap_or_else(|| "?".into());
    let verdict = if a.denied { "CHẶN" } else { "SẼ CHẶN" };
    let what = if a.target == "mồi" { "đọc mồi" } else { "đọc khóa" };
    println!("[{verdict}] {what} {} bởi {who}", a.path.display());
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("khien-vault-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn sign_verify_all_algs() {
        for alg in [Alg::Ed25519, Alg::MlDsa65, Alg::HybridSign] {
            let seed = random(alg.seed_len()).unwrap();
            let pk = public_from_seed(alg, &seed).unwrap();
            let sig = sign(alg, &seed, b"hello").unwrap();
            assert!(verify(alg, &pk, b"hello", &sig), "{}", alg.name());
            assert!(!verify(alg, &pk, b"hellO", &sig), "{} chấp nhận thông điệp sai", alg.name());
            let mut bad = sig.clone();
            bad[3] ^= 1;
            assert!(!verify(alg, &pk, b"hello", &bad), "{} chấp nhận chữ ký sai", alg.name());
        }
    }

    #[test]
    fn hybrid_sign_needs_both_halves() {
        let seed = random(64).unwrap();
        let pk = public_from_seed(Alg::HybridSign, &seed).unwrap();
        let sig = sign(Alg::HybridSign, &seed, b"m").unwrap();
        // Hỏng riêng phần ML-DSA: Ed25519 vẫn đúng nhưng tổng thể phải sai.
        let mut bad = sig.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(ed_verify(&pk[..32], b"m", &bad[..64]));
        assert!(!verify(Alg::HybridSign, &pk, b"m", &bad));
    }

    #[test]
    fn seal_roundtrip_and_tamper() {
        let seed = random(Alg::HybridKem.seed_len()).unwrap();
        let pk = public_from_seed(Alg::HybridKem, &seed).unwrap();
        let sealed = seal(&pk, b"bi mat").unwrap();
        assert_eq!(&unseal(&seed, &sealed).unwrap()[..], b"bi mat");
        for i in [12, 50, sealed.len() - 1] {
            let mut t = sealed.clone();
            t[i] ^= 1;
            assert!(unseal(&seed, &t).is_err(), "sửa byte {i} mà vẫn mở được");
        }
        let other = random(Alg::HybridKem.seed_len()).unwrap();
        assert!(unseal(&other, &sealed).is_err());
    }

    #[test]
    fn secret_file_encryption() {
        let seed = random(32).unwrap();
        let enc = encode_secret("k", Alg::Ed25519, &seed, Some(b"pw")).unwrap();
        assert!(!enc.windows(32).any(|w| w == &seed[..]), "seed nằm trần trong file");
        assert_eq!(&decode_secret("k", &enc, Some(b"pw")).unwrap().1[..], &seed[..]);
        assert!(decode_secret("k", &enc, Some(b"sai")).is_err());
        assert!(decode_secret("k", &enc, None).is_err());
        // Đổi tên khóa (AAD) cũng làm hỏng.
        assert!(decode_secret("k2", &enc, Some(b"pw")).is_err());
    }

    #[test]
    fn vault_on_disk() {
        let d = tmpdir("disk");
        let v = Vault::init(&d).unwrap();
        assert_eq!(fs::metadata(&d).unwrap().permissions().mode() & 0o777, 0o700);
        v.keygen("sig", Alg::HybridSign, None).unwrap();
        assert_eq!(fs::metadata(v.secret_path("sig")).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(v.keygen("sig", Alg::Ed25519, None).is_err(), "ghi đè khóa cũ");
        assert!(v.keygen("../x", Alg::Ed25519, None).is_err());
        let f = d.join("msg.txt");
        fs::write(&f, b"noi dung").unwrap();
        let sig = v.sign_file("sig", &f, None).unwrap();
        let (alg, pk) = decode_public(&fs::read_to_string(v.public_path("sig")).unwrap()).unwrap();
        let (salg, s) = decode_sig(&sig).unwrap();
        assert_eq!(alg, salg);
        assert!(verify(alg, &pk, b"noi dung", &s));
        let m = v.manifest().unwrap();
        assert_eq!(m.key.len(), 1);
        assert_eq!(m.decoy.len(), honeytoken::KINDS.len());
        assert!(!d.join(".khien-decoys.json").exists(), "bản kê mồi lộ cạnh mồi");
        fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn malformed_text_does_not_panic() {
        assert!(unhex("ừa").is_err());
        assert!(decode_sig("khien-sig v1 ed25519 ừừ").is_err());
        assert!(decode_public("khien-pub v1 ed25519 zz").is_err());
        assert!(decode_secret("k", b"KHIENSK1\x09\x00", None).is_err());
        assert!(unseal(&[0u8; 96], b"KHIENSEAL1short").is_err());
    }

    /// Đối chiếu với bản cài đặt độc lập (thư viện cryptography của Python):
    /// lab/pqc-interop.py ghi bản mã ML-KEM và bí mật chung; khien phải giải
    /// ra đúng bí mật đó. Chạy: KHIEN_INTEROP=<thư-mục> cargo test -- --ignored
    #[test]
    #[ignore]
    fn interop_mlkem_decapsulate() {
        use ml_kem::kem::Decapsulate;
        let dir = PathBuf::from(std::env::var("KHIEN_INTEROP").expect("đặt KHIEN_INTEROP"));
        let (_, seed) = decode_secret("k", &fs::read(dir.join("k.sec")).unwrap(), None).unwrap();
        let ct = fs::read(dir.join("py.ct")).unwrap();
        let ss = fs::read(dir.join("py.ss")).unwrap();
        let ct = ml_kem::array::Array::try_from(&ct[..]).unwrap();
        assert_eq!(&kem_dk(&seed[32..]).unwrap().decapsulate(&ct)[..], &ss[..]);
    }

    #[test]
    fn layout_classification() {
        let l = Layout {
            decoys: [PathBuf::from("/v/credentials")].into(),
            keys_dir: "/v/keys".into(),
            manifest: "/v/vault.toml".into(),
        };
        assert_eq!(l.kind(Path::new("/v/credentials")), Kind::Decoy);
        assert_eq!(l.kind(Path::new("/v/keys/a.sec")), Kind::Guarded);
        assert_eq!(l.kind(Path::new("/v/vault.toml")), Kind::Guarded);
        assert_eq!(l.kind(Path::new("/v/keys/a.pub")), Kind::Free);
    }
}
