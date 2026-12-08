//! ローカルのアンロック鍵と、それで封印した鍵のファイル。
//!
//! - アンロック鍵：32 バイトの乱数。Windows 側では DPAPI（`CryptProtectData`）で保護して
//!   ディスクに置き、解錠のときにだけ取り出してメモリに持つ
//! - 封印した鍵：`store_key` で `persist: true` を付けて預けられた鍵を、アンロック鍵で
//!   XChaCha20-Poly1305（ADR 0006 と同じ AEAD）で暗号化したもの。AAD に `key_id` と
//!   `vault_id` を入れ、ファイルの中で入れ替えられたら復号に失敗させる

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use zeroize::Zeroizing;

/// アンロック鍵の長さ。
pub const UNLOCK_KEY_LEN: usize = 32;
/// XChaCha20-Poly1305 の nonce の長さ。
pub const NONCE_LEN: usize = 24;
/// 封印したファイルの書式の版。
pub const SEALED_FILE_VERSION: u32 = 1;

const AAD_LABEL: &[u8] = b"serk-win-agent/v1/sealed-key";

/// メモリ上のアンロック鍵。破棄時にゼロ化する。
pub type UnlockKey = Zeroizing<[u8; UNLOCK_KEY_LEN]>;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SealError {
    #[error("乱数を取得できません")]
    Random,
    #[error("封印した鍵を復号できません")]
    Decrypt,
    #[error("封印した鍵の書式が正しくありません")]
    Format,
}

/// 封印した 1 つの鍵。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedEntry {
    pub vault_id: String,
    /// nonce（base64）。
    pub nonce: String,
    /// 暗号文とタグ（base64）。
    pub ciphertext: String,
}

/// 封印した鍵のファイル（`keys.json`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedFile {
    pub version: u32,
    pub keys: BTreeMap<String, SealedEntry>,
}

impl Default for SealedFile {
    fn default() -> Self {
        Self {
            version: SEALED_FILE_VERSION,
            keys: BTreeMap::new(),
        }
    }
}

impl SealedFile {
    pub fn from_json(bytes: &[u8]) -> Result<Self, SealError> {
        let f: Self = serde_json::from_slice(bytes).map_err(|_| SealError::Format)?;
        if f.version != SEALED_FILE_VERSION {
            return Err(SealError::Format);
        }
        Ok(f)
    }

    pub fn to_json(&self) -> Vec<u8> {
        // 文字列と数値だけなので失敗しない。万一失敗したら空のファイルにする
        serde_json::to_vec_pretty(self).unwrap_or_else(|_| b"{}".to_vec())
    }
}

/// 新しいアンロック鍵を作る。
pub fn generate_unlock_key() -> Result<UnlockKey, SealError> {
    let mut key = Zeroizing::new([0u8; UNLOCK_KEY_LEN]);
    getrandom::getrandom(key.as_mut()).map_err(|_| SealError::Random)?;
    Ok(key)
}

/// 32 バイトのスライスからアンロック鍵を作る（長さが違えば `Format`）。
pub fn unlock_key_from_slice(bytes: &[u8]) -> Result<UnlockKey, SealError> {
    let arr: [u8; UNLOCK_KEY_LEN] = bytes.try_into().map_err(|_| SealError::Format)?;
    Ok(Zeroizing::new(arr))
}

fn aad(key_id: &str, vault_id: &str) -> Vec<u8> {
    let mut a = Vec::with_capacity(AAD_LABEL.len() + key_id.len() + vault_id.len() + 2);
    a.extend_from_slice(AAD_LABEL);
    a.push(0);
    a.extend_from_slice(key_id.as_bytes());
    a.push(0);
    a.extend_from_slice(vault_id.as_bytes());
    a
}

/// 鍵をアンロック鍵で封印する。
pub fn seal(
    unlock_key: &UnlockKey,
    key_id: &str,
    vault_id: &str,
    material: &[u8],
) -> Result<SealedEntry, SealError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| SealError::Random)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: material,
                aad: &aad(key_id, vault_id),
            },
        )
        .map_err(|_| SealError::Random)?;
    Ok(SealedEntry {
        vault_id: vault_id.to_string(),
        nonce: B64.encode(nonce),
        ciphertext: B64.encode(ct),
    })
}

/// 封印した鍵を取り出す。
pub fn unseal(
    unlock_key: &UnlockKey,
    key_id: &str,
    entry: &SealedEntry,
) -> Result<Zeroizing<Vec<u8>>, SealError> {
    let nonce = B64.decode(&entry.nonce).map_err(|_| SealError::Format)?;
    if nonce.len() != NONCE_LEN {
        return Err(SealError::Format);
    }
    let ct = B64
        .decode(&entry.ciphertext)
        .map_err(|_| SealError::Format)?;
    let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
    cipher
        .decrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &ct,
                aad: &aad(key_id, &entry.vault_id),
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| SealError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_round_trip() {
        let k = generate_unlock_key().unwrap();
        let e = seal(&k, "k1", "dev", b"secret-material").unwrap();
        assert_eq!(e.vault_id, "dev");
        assert!(!e.ciphertext.contains("secret"));
        assert_eq!(unseal(&k, "k1", &e).unwrap().as_slice(), b"secret-material");
    }

    #[test]
    fn nonces_differ() {
        let k = generate_unlock_key().unwrap();
        let a = seal(&k, "k1", "dev", b"x").unwrap();
        let b = seal(&k, "k1", "dev", b"x").unwrap();
        assert_ne!(a.nonce, b.nonce);
    }

    #[test]
    fn aad_binds_key_id_and_vault_id() {
        let k = generate_unlock_key().unwrap();
        let e = seal(&k, "k1", "dev", b"x").unwrap();
        assert_eq!(unseal(&k, "k2", &e), Err(SealError::Decrypt));
        let mut moved = e.clone();
        moved.vault_id = "prod".into();
        assert_eq!(unseal(&k, "k1", &moved), Err(SealError::Decrypt));
    }

    #[test]
    fn wrong_key_fails() {
        let k = generate_unlock_key().unwrap();
        let other = generate_unlock_key().unwrap();
        let e = seal(&k, "k1", "dev", b"x").unwrap();
        assert_eq!(unseal(&other, "k1", &e), Err(SealError::Decrypt));
    }

    #[test]
    fn file_round_trip_and_version_check() {
        let k = generate_unlock_key().unwrap();
        let mut f = SealedFile::default();
        f.keys
            .insert("k1".into(), seal(&k, "k1", "dev", b"x").unwrap());
        let back = SealedFile::from_json(&f.to_json()).unwrap();
        assert_eq!(back, f);
        assert_eq!(
            SealedFile::from_json(br#"{"version":2,"keys":{}}"#),
            Err(SealError::Format)
        );
        assert_eq!(SealedFile::from_json(b"nope"), Err(SealError::Format));
    }

    #[test]
    fn unlock_key_from_slice_checks_length() {
        assert!(unlock_key_from_slice(&[0u8; 32]).is_ok());
        assert_eq!(
            unlock_key_from_slice(&[0u8; 31]).unwrap_err(),
            SealError::Format
        );
    }
}
