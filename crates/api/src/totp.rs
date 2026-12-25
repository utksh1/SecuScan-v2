//! RFC 6238 TOTP plus encrypted-at-rest secret handling for account MFA.

use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit, Nonce};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use rand::RngCore;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

type HmacSha1 = Hmac<Sha1>;
const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn new_secret() -> String {
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base32_encode(&bytes)
}

pub fn otpauth_uri(email: &str, secret: &str) -> String {
    let label = url::form_urlencoded::byte_serialize(format!("SecuScan:{email}").as_bytes())
        .collect::<String>();
    format!(
        "otpauth://totp/{label}?secret={secret}&issuer=SecuScan&algorithm=SHA1&digits=6&period=30"
    )
}

pub fn verify_code(secret: &str, supplied: &str) -> bool {
    if supplied.len() != 6 || !supplied.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let Ok(key) = base32_decode(secret) else {
        return false;
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default();
    [
        now / 30,
        now.saturating_sub(30) / 30,
        now.saturating_add(30) / 30,
    ]
    .into_iter()
    .any(|step| constant_time_eq(&hotp(&key, step, 6), supplied))
}

pub fn current_code(secret: &str) -> Result<String, String> {
    let key = base32_decode(secret)?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    Ok(hotp(&key, now / 30, 6))
}

fn hotp(key: &[u8], counter: u64, digits: u32) -> String {
    let mut mac = <HmacSha1 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let digest = mac.finalize().into_bytes();
    let offset = (digest[19] & 0x0f) as usize;
    let binary = ((u32::from(digest[offset]) & 0x7f) << 24)
        | (u32::from(digest[offset + 1]) << 16)
        | (u32::from(digest[offset + 2]) << 8)
        | u32::from(digest[offset + 3]);
    format!(
        "{:0width$}",
        binary % 10u32.pow(digits),
        width = digits as usize
    )
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    let mut mismatch = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) {
        mismatch |=
            a.as_bytes().get(i).copied().unwrap_or(0) ^ b.as_bytes().get(i).copied().unwrap_or(0);
    }
    mismatch == 0
}

pub fn encrypt_secret(master: &str, secret: &str) -> Result<String, String> {
    let key = Sha256::digest(master.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let ciphertext = cipher
        .encrypt(Nonce::from_slice(&nonce), secret.as_bytes())
        .map_err(|_| "could not encrypt MFA secret".to_string())?;
    let mut combined = nonce.to_vec();
    combined.extend(ciphertext);
    Ok(STANDARD.encode(combined))
}

pub fn decrypt_secret(master: &str, stored: &str) -> Result<String, String> {
    let combined = STANDARD.decode(stored).map_err(|e| e.to_string())?;
    if combined.len() < 13 {
        return Err("invalid encrypted MFA secret".into());
    }
    let key = Sha256::digest(master.as_bytes());
    let cipher = Aes256Gcm::new_from_slice(&key).map_err(|e| e.to_string())?;
    let plain = cipher
        .decrypt(Nonce::from_slice(&combined[..12]), &combined[12..])
        .map_err(|_| "could not decrypt MFA secret".to_string())?;
    String::from_utf8(plain).map_err(|e| e.to_string())
}

pub fn recovery_codes() -> (Vec<String>, Vec<String>) {
    let mut codes = Vec::with_capacity(8);
    let mut hashes = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut raw = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        let code = hex::encode_upper(raw);
        hashes.push(hex::encode(Sha256::digest(code.as_bytes())));
        codes.push(code);
    }
    (codes, hashes)
}

pub fn recovery_hash(code: &str) -> String {
    hex::encode(Sha256::digest(code.trim().to_ascii_uppercase().as_bytes()))
}

fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

fn base32_decode(input: &str) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    let mut buffer = 0u32;
    let mut bits = 0u8;
    for ch in input.bytes().filter(|b| *b != b'=') {
        let upper = ch.to_ascii_uppercase();
        let value = B32
            .iter()
            .position(|b| *b == upper)
            .ok_or("invalid base32 secret")?;
        buffer = (buffer << 5) | value as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_6238_sha1_vector() {
        let secret = base32_encode(b"12345678901234567890");
        assert_eq!(hotp(&base32_decode(&secret).unwrap(), 1, 8), "94287082");
    }

    #[test]
    fn encrypted_secret_roundtrips_and_authenticates() {
        let encrypted = encrypt_secret("jwt-secret", "JBSWY3DPEHPK3PXP").unwrap();
        assert_eq!(
            decrypt_secret("jwt-secret", &encrypted).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        assert!(decrypt_secret("wrong-key", &encrypted).is_err());
    }

    #[test]
    fn recovery_codes_are_hashed_and_unique() {
        let (codes, hashes) = recovery_codes();
        assert_eq!(codes.len(), 8);
        assert_eq!(hashes.len(), 8);
        assert_eq!(recovery_hash(&codes[0]), hashes[0]);
        assert_ne!(codes[0], hashes[0]);
    }
}
