//! 確認値（`CreatorRegistryPin`）を届けたペアリングの控え（ADR 0020 の「ペアリングをやり直したとき」）。
//!
//! `CreatorRegistryPin` は `deny_unknown_fields` なので、形を変えずサービス専用フォルダの別の封印ファイルに
//! ペアリングの ID とやり直しの番号を添える。前の版の常駐サービスは、このファイルを読まない。

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::sealed::{NONCE_LEN, SealError, UnlockKey};

/// ファイルの書式の版。
pub const CREATOR_CHECKPOINT_SOURCES_VERSION: u32 = 1;
/// 封印の AAD。別の用途のファイルへ入れ替えられないようにする。
const AAD_LABEL: &[u8] = b"serk-win-agent/v1/creator-checkpoint-sources";

/// 確認値を届けたペアリングと、その確認値。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorCheckpointSource {
    pub version: u64,
    pub digest: [u8; 32],
    pub pairing_id: String,
    pub pairing_number: u64,
}

/// `scope_key` の戻り値 → 確認値を届けたペアリング。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreatorCheckpointSources {
    pub entries: BTreeMap<String, CreatorCheckpointSource>,
}

/// 確認値のスコープ（origin・アカウント ID・Account Key ID）をファイルのキーにする。
pub fn scope_key(origin: &str, account_id: &str, account_key_id: &str) -> String {
    serde_json::to_string(&(origin, account_id, account_key_id)).unwrap_or_default()
}

impl CreatorCheckpointSources {
    /// 中身を JSON にし、アンロック鍵で封印する。
    pub fn seal(&self, unlock_key: &UnlockKey) -> Result<SealedCheckpointSources, SealError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(self).map_err(|_| SealError::Format)?);
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| SealError::Random)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
        let ciphertext = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: plaintext.as_slice(),
                    aad: AAD_LABEL,
                },
            )
            .map_err(|_| SealError::Decrypt)?;
        Ok(SealedCheckpointSources {
            version: CREATOR_CHECKPOINT_SOURCES_VERSION,
            nonce: B64.encode(nonce),
            ciphertext: B64.encode(ciphertext),
        })
    }
}

/// ディスクに置く形。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedCheckpointSources {
    pub version: u32,
    /// nonce（base64）。
    pub nonce: String,
    /// 暗号文とタグ（base64）。
    pub ciphertext: String,
}

impl SealedCheckpointSources {
    pub fn open(&self, unlock_key: &UnlockKey) -> Result<CreatorCheckpointSources, SealError> {
        if self.version != CREATOR_CHECKPOINT_SOURCES_VERSION {
            return Err(SealError::Format);
        }
        let nonce = B64.decode(&self.nonce).map_err(|_| SealError::Format)?;
        if nonce.len() != NONCE_LEN {
            return Err(SealError::Format);
        }
        let ciphertext = B64
            .decode(&self.ciphertext)
            .map_err(|_| SealError::Format)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(unlock_key.as_ref()));
        let plaintext = cipher
            .decrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &ciphertext,
                    aad: AAD_LABEL,
                },
            )
            .map(Zeroizing::new)
            .map_err(|_| SealError::Decrypt)?;
        serde_json::from_slice(&plaintext).map_err(|_| SealError::Format)
    }

    pub fn from_json(bytes: &[u8]) -> Result<Self, SealError> {
        let file: Self = serde_json::from_slice(bytes).map_err(|_| SealError::Format)?;
        if file.version != CREATOR_CHECKPOINT_SOURCES_VERSION {
            return Err(SealError::Format);
        }
        Ok(file)
    }

    pub fn to_json(&self) -> Result<Vec<u8>, SealError> {
        serde_json::to_vec_pretty(self).map_err(|_| SealError::Format)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed::generate_unlock_key;

    #[test]
    fn sealed_sources_round_trip_and_reject_wrong_key() {
        let k = generate_unlock_key().unwrap();
        let mut sources = CreatorCheckpointSources::default();
        sources.entries.insert(
            scope_key("https://example.com", "acct", "ak"),
            CreatorCheckpointSource {
                version: 3,
                digest: [7u8; 32],
                pairing_id: "pair-1".into(),
                pairing_number: 2,
            },
        );
        let sealed = sources.seal(&k).unwrap();
        assert_eq!(sealed.open(&k).unwrap(), sources);
        assert_eq!(
            sealed.open(&generate_unlock_key().unwrap()).unwrap_err(),
            SealError::Decrypt
        );
        let json = sealed.to_json().unwrap();
        assert_eq!(SealedCheckpointSources::from_json(&json).unwrap(), sealed);
        assert!(!String::from_utf8_lossy(&json).contains("pair-1"));
    }
}
