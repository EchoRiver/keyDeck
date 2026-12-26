use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Nonce,
};
use anyhow::{anyhow, Result};
use argon2::{
    password_hash::{rand_core::OsRng, PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use rand::RngCore;
use sha2::{Digest, Sha256};
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};

#[derive(Clone)]
pub struct CryptoBox {
    master_key: [u8; 32],
}

impl CryptoBox {
    pub fn from_env(env_name: &str) -> Self {
        if let Ok(raw) = std::env::var(env_name) {
            let trimmed = raw.trim();
            if !trimmed.is_empty() {
                let mut hasher = Sha256::new();
                hasher.update(trimmed.as_bytes());
                let digest = hasher.finalize();
                let mut key = [0u8; 32];
                key.copy_from_slice(&digest);
                return Self { master_key: key };
            }
        }
        // Fallback deterministic-per-data-dir key generation is done in main if env unset;
        // here we generate a random key for safe default.
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        Self { master_key: key }
    }

    pub fn from_bytes(key: [u8; 32]) -> Self {
        Self { master_key: key }
    }

    pub fn encrypt(&self, plaintext: &str) -> Result<String> {
        let cipher = Aes256Gcm::new_from_slice(&self.master_key)
            .map_err(|e| anyhow!("cipher init error: {e}"))?;
        let mut nonce_bytes = [0u8; 12];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);
        let ct = cipher
            .encrypt(nonce, plaintext.as_bytes())
            .map_err(|e| anyhow!("encrypt error: {e}"))?;
        let mut out = Vec::with_capacity(12 + ct.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(B64.encode(out))
    }

    pub fn decrypt(&self, encoded: &str) -> Result<String> {
        let raw = B64.decode(encoded).map_err(|e| anyhow!("base64 error: {e}"))?;
        if raw.len() < 13 {
            return Err(anyhow!("ciphertext too short"));
        }
        let (nonce_bytes, ct) = raw.split_at(12);
        let cipher = Aes256Gcm::new_from_slice(&self.master_key)
            .map_err(|e| anyhow!("cipher init error: {e}"))?;
        let pt = cipher
            .decrypt(Nonce::from_slice(nonce_bytes), ct)
            .map_err(|_| anyhow!("decryption failed"))?;
        String::from_utf8(pt).map_err(|e| anyhow!("utf8 error: {e}"))
    }
}

pub fn encrypt_with_passphrase(plaintext: &str, passphrase: &str) -> Result<String> {
    if passphrase.len() < 4 {
        return Err(anyhow!("备份口令至少 4 个字符"));
    }
    let mut salt = [0u8; 16];
    OsRng.fill_bytes(&mut salt);
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), &salt, &mut key)
        .map_err(|e| anyhow!("kdf error: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher error: {e}"))?;
    let mut nonce_bytes = [0u8; 12];
    OsRng.fill_bytes(&mut nonce_bytes);
    let ct = cipher
        .encrypt(Nonce::from_slice(&nonce_bytes), plaintext.as_bytes())
        .map_err(|e| anyhow!("encrypt error: {e}"))?;
    let mut out = Vec::with_capacity(16 + 12 + ct.len());
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(B64.encode(out))
}

pub fn decrypt_with_passphrase(encoded: &str, passphrase: &str) -> Result<String> {
    let raw = B64.decode(encoded.trim()).map_err(|_| anyhow!("备份包格式无效"))?;
    if raw.len() < 29 {
        return Err(anyhow!("备份包已损坏"));
    }
    let (salt, rest) = raw.split_at(16);
    let (nonce_bytes, ct) = rest.split_at(12);
    let mut key = [0u8; 32];
    Argon2::default()
        .hash_password_into(passphrase.as_bytes(), salt, &mut key)
        .map_err(|e| anyhow!("kdf error: {e}"))?;
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| anyhow!("cipher error: {e}"))?;
    let pt = cipher
        .decrypt(Nonce::from_slice(nonce_bytes), ct)
        .map_err(|_| anyhow!("口令错误或备份包已损坏"))?;
    String::from_utf8(pt).map_err(|e| anyhow!("utf8 error: {e}"))
}

pub fn hash_password(password: &str) -> Result<String> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow!("password hash error: {e}"))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let Ok(parsed) = PasswordHash::new(hash) else {
        return false;
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

pub fn mask_secret(secret: &str) -> String {
    let chars: Vec<char> = secret.chars().collect();
    if chars.len() <= 8 {
        return "****".into();
    }
    let prefix: String = chars.iter().take(4).collect();
    let suffix: String = chars.iter().skip(chars.len() - 4).collect();
    format!("{prefix}****{suffix}")
}

pub fn random_token(byte_len: usize) -> String {
    let mut buf = vec![0u8; byte_len];
    OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

pub fn generate_secret(key_type: &str, prefix: Option<&str>, length: usize) -> Result<(String, Option<String>, String)> {
    let len = length.clamp(16, 128);
    match key_type {
        "api_key" => {
            let pfx = prefix.unwrap_or("tmp_").trim();
            let raw = random_token(len / 2);
            let full = format!("{pfx}{raw}");
            let fp = sha256_hex(full.as_bytes());
            Ok((full, None, fp))
        }
        "ssh_ed25519" => {
            let kp = generate_ssh_keypair("ed25519", "keydeck", None)?;
            Ok((kp.private_pem, Some(kp.public_openssh), kp.fingerprint))
        }
        "secret" => {
            let mut buf = vec![0u8; len];
            OsRng.fill_bytes(&mut buf);
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&buf);
            let fp = sha256_hex(encoded.as_bytes());
            Ok((encoded, None, fp))
        }
        _ => Err(anyhow!("不支持的凭据类型")),
    }
}

pub struct GeneratedSshKeypair {
    pub private_pem: String,
    pub public_openssh: String,
    pub fingerprint: String,
    pub algorithm: String,
}

pub fn generate_ssh_keypair(
    algo: &str,
    comment: &str,
    passphrase: Option<&str>,
) -> Result<GeneratedSshKeypair> {
    let normalized = algo.trim().to_lowercase();
    let (mut priv_key, algo_label) = match normalized.as_str() {
        "ed25519" | "" => (
            PrivateKey::random(&mut OsRng, Algorithm::Ed25519)
                .map_err(|e| anyhow!("ed25519 generation failed: {e}"))?,
            "ed25519".to_string(),
        ),
        "rsa" | "rsa2048" | "rsa4096" => (
            PrivateKey::random(&mut OsRng, Algorithm::Rsa { hash: None })
                .map_err(|e| anyhow!("rsa generation failed: {e}"))?,
            "rsa".to_string(),
        ),
        other => return Err(anyhow!("不支持的算法: {other}（仅支持 ed25519 / rsa）")),
    };

    if !comment.trim().is_empty() {
        priv_key.set_comment(comment.trim());
    }

    let pub_openssh = priv_key
        .public_key()
        .to_openssh()
        .map_err(|e| anyhow!("public key encode failed: {e}"))?;
    let fingerprint = priv_key
        .public_key()
        .fingerprint(HashAlg::Sha256)
        .to_string();

    let final_priv = if let Some(pw) = passphrase.filter(|s| !s.is_empty()) {
        priv_key
            .encrypt(&mut OsRng, pw)
            .map_err(|e| anyhow!("private key encrypt failed: {e}"))?
    } else {
        priv_key
    };

    let private_pem = final_priv
        .to_openssh(LineEnding::LF)
        .map_err(|e| anyhow!("private key encode failed: {e}"))?
        .to_string();

    Ok(GeneratedSshKeypair {
        private_pem,
        public_openssh: pub_openssh,
        fingerprint,
        algorithm: algo_label,
    })
}

pub fn validate_key_filename(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(anyhow!("密钥名称不能为空"));
    }
    if trimmed.len() > 64 {
        return Err(anyhow!("密钥名称不能超过 64 个字符"));
    }
    if trimmed.contains("..") || trimmed.contains('/') || trimmed.contains('\\') || trimmed.contains(':') {
        return Err(anyhow!("密钥名称不能包含路径字符"));
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(anyhow!("密钥名称仅允许字母、数字、点、短横线和下划线"));
    }
    Ok(trimmed.to_string())
}
