//! XChaCha20-Poly1305 によるバージョン付き暗号エンベロープ（ADR 0006）。
//!
//! 文字列表現は `v1:xchacha20poly1305:<nonce>:<ciphertext>` とする。
//! `<nonce>`（24 バイト）と `<ciphertext>`（暗号文 + 16 バイトの認証タグ）は
//! パディングなしの base64url で書く。
//!
//! AAD には、エンベロープのバージョン・アルゴリズム・`record_kind`・`vault_id`・`item_id` を
//! 長さ付きで連結したバイト列を使う。暗号文を別のアイテムや別の種別へ移植すると復号に失敗する。
//! 現行のアイテム（`item`）と履歴スナップショット（`item_revision`）は、さらに版番号を足す。
//! 古い版の暗号文を新しい版として返されると復号に失敗する（巻き戻しの検知、ADR 0006・0008）。

use core::fmt;
use core::str::FromStr;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};

use crate::error::{Error, Result};
use crate::keys::{Plaintext, SymmetricKey};

/// XChaCha20-Poly1305 の nonce 長（バイト、192bit）。
pub const NONCE_LEN: usize = 24;
/// Poly1305 の認証タグ長（バイト）。
pub const TAG_LEN: usize = 16;

/// Vault 作成・編集 API の本文に入るメタデータのエンベロープを IPC で扱うための上限。
pub const MAX_VAULT_METADATA_ENVELOPE_LEN: usize = 2 * 1024 * 1024;

/// エンベロープの、暗号文以外の部分の長さ（`v1:xchacha20poly1305:` と nonce の base64 と `:`）。
const ENVELOPE_FIXED_LEN: usize = "v1:xchacha20poly1305:".len() + (NONCE_LEN * 4).div_ceil(3) + 1;

/// 平文 `n` バイトを暗号化したエンベロープの長さ（暗号文は URL セーフ・パディングなしの base64）。
pub const fn envelope_len(n: usize) -> usize {
    ENVELOPE_FIXED_LEN + ((n + TAG_LEN) * 4).div_ceil(3)
}

/// エンベロープが `max` バイトに収まる、最大の平文の長さ。
pub const fn max_plaintext_for_envelope(max: usize) -> usize {
    (max - ENVELOPE_FIXED_LEN) * 3 / 4 - TAG_LEN
}

/// AAD の先頭に置くドメイン分離ラベル。
const AAD_DOMAIN: &[u8] = b"serk/aad";

/// エンベロープのフォーマットバージョン。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    V1,
}

impl Version {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::V1 => "v1",
        }
    }
}

/// AEAD アルゴリズムの識別子。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    XChaCha20Poly1305,
}

impl Algorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::XChaCha20Poly1305 => "xchacha20poly1305",
        }
    }
}

/// 暗号文が何を包んでいるか。AAD に含めて、種別をまたいだ差し替えを検知する。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// 現行のアイテム本体。
    Item,
    /// アイテムの履歴スナップショット（ADR 0008）。
    ItemRevision,
    /// ラップされた Vault Key。
    VaultKeyWrap,
    /// Vault の暗号化メタデータ（名前・説明）。
    VaultMetadata,
    /// Master Key で包んだ Account Key（ADR 0017 の 1）。`item_id` は Account Key の ID。
    AccountKeyWrap,
    /// PRF Wrap Key で包んだ Account Key の v1（読むだけ。ADR 0017 の 1）。`item_id` はクレデンシャル ID。
    AccountKeyPrfWrap,
    /// 復旧キーの鍵で包んだ Account Key の v1（読むだけ。ADR 0018 の 2）。`item_id` は復旧キーの ID。
    AccountKeyRecoveryWrap,
    /// PRF Wrap Key で包んだ Account Key の v2。v1 に加えて、`vault_id` に Account Key の ID を入れる。
    AccountKeyPrfWrapV2,
    /// 復旧キーの鍵で包んだ Account Key の v2。v1 に加えて、`vault_id` に Account Key の ID を入れる。
    AccountKeyRecoveryWrapV2,
    /// このブラウザに登録した Windows サービスのペアリング鍵。
    WebPairing,
}

impl RecordKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Item => "item",
            Self::ItemRevision => "item_revision",
            Self::VaultKeyWrap => "vault-key",
            Self::VaultMetadata => "vault-meta",
            Self::AccountKeyWrap => "account_key",
            Self::AccountKeyPrfWrap => "account_key_prf",
            Self::AccountKeyRecoveryWrap => "account_key_recovery",
            Self::AccountKeyPrfWrapV2 => "account_key_prf_v2",
            Self::AccountKeyRecoveryWrapV2 => "account_key_recovery_v2",
            Self::WebPairing => "web_pairing",
        }
    }
}

impl FromStr for RecordKind {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        match s {
            "item" => Ok(Self::Item),
            "item_revision" => Ok(Self::ItemRevision),
            "vault-key" => Ok(Self::VaultKeyWrap),
            "vault-meta" => Ok(Self::VaultMetadata),
            "account_key" => Ok(Self::AccountKeyWrap),
            "account_key_prf" => Ok(Self::AccountKeyPrfWrap),
            "account_key_recovery" => Ok(Self::AccountKeyRecoveryWrap),
            "account_key_prf_v2" => Ok(Self::AccountKeyPrfWrapV2),
            "account_key_recovery_v2" => Ok(Self::AccountKeyRecoveryWrapV2),
            "web_pairing" => Ok(Self::WebPairing),
            _ => Err(Error::MalformedEnvelope("record_kind が不明です")),
        }
    }
}

/// 暗号文に結び付ける関連データ。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Aad {
    pub vault_id: String,
    pub item_id: String,
    pub record_kind: RecordKind,
    /// アイテムの版番号（現行は [`Aad::item`]、履歴は [`Aad::revision`]。ADR 0006・0008）か、
    /// ラップ済みの Vault Key の鍵の世代（[`Aad::vault_key`]、ADR 0013）。
    /// `None` なら AAD に含めない（Vault メタデータ）。
    pub revision: Option<u64>,
}

impl Aad {
    pub fn new(
        vault_id: impl Into<String>,
        item_id: impl Into<String>,
        record_kind: RecordKind,
    ) -> Self {
        Self {
            vault_id: vault_id.into(),
            item_id: item_id.into(),
            record_kind,
            revision: None,
        }
    }

    /// 現行のアイテム用の AAD（`record_kind = item` と、そのアイテムの版番号）。
    ///
    /// 版番号はアイテムの中身を保存するたびに 1 ずつ増える（作成で 1）。サーバが古い版の
    /// 暗号文を新しい版番号で返しても、AAD が合わずに復号に失敗する。
    pub fn item(vault_id: impl Into<String>, item_id: impl Into<String>, revision: u64) -> Self {
        Self {
            revision: Some(revision),
            ..Self::new(vault_id, item_id, RecordKind::Item)
        }
    }

    /// Vault のメタデータはアイテム ID も版番号も持たない。
    pub fn vault_metadata(vault_id: &str) -> Self {
        Self::new(vault_id, "", RecordKind::VaultMetadata)
    }

    /// ラップ済みの Vault Key 用の AAD（`record_kind = vault-key` と鍵の世代 `key_epoch`）。
    ///
    /// 鍵の世代は Vault の作成で 1、ローテーションのたびに 1 増える（ADR 0013）。サーバが古い
    /// ラップ済み鍵を新しい世代として返しても、AAD が合わずに取り出せない。
    pub fn vault_key(vault_id: impl Into<String>, key_epoch: u64) -> Self {
        Self {
            revision: Some(key_epoch),
            ..Self::new(vault_id, "", RecordKind::VaultKeyWrap)
        }
    }

    /// 履歴スナップショット用の AAD（`record_kind = item_revision` と版番号）。
    pub fn revision(
        vault_id: impl Into<String>,
        item_id: impl Into<String>,
        revision_number: u64,
    ) -> Self {
        Self {
            revision: Some(revision_number),
            ..Self::new(vault_id, item_id, RecordKind::ItemRevision)
        }
    }

    /// AEAD に渡す正規化済みのバイト列を作る。
    ///
    /// 各フィールドを「8 バイトのビッグエンディアン長（u64）+ 中身」で連結する。
    /// 区切り文字に頼らないので、フィールドの境界をずらした偽装ができない。
    /// 版番号があれば、7 番目のフィールド（8 バイトのビッグエンディアン）として足す。
    /// 版番号の無い AAD のバイト列は以前と変わらない（golden vector を保つ）。
    pub fn to_bytes(&self, version: Version, algorithm: Algorithm) -> Vec<u8> {
        let fields: [&[u8]; 6] = [
            AAD_DOMAIN,
            version.as_str().as_bytes(),
            algorithm.as_str().as_bytes(),
            self.record_kind.as_str().as_bytes(),
            self.vault_id.as_bytes(),
            self.item_id.as_bytes(),
        ];
        let mut out = Vec::with_capacity(fields.iter().map(|f| 8 + f.len()).sum());
        for field in fields {
            out.extend_from_slice(&(field.len() as u64).to_be_bytes());
            out.extend_from_slice(field);
        }
        if let Some(revision) = self.revision {
            let bytes = revision.to_be_bytes();
            out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
            out.extend_from_slice(&bytes);
        }
        out
    }
}

/// バージョン付きの暗号エンベロープ。
#[derive(Clone, PartialEq, Eq)]
pub struct Envelope {
    pub version: Version,
    pub algorithm: Algorithm,
    pub nonce: [u8; NONCE_LEN],
    /// 暗号文 + 認証タグ。
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Envelope")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("ciphertext_len", &self.ciphertext.len())
            .finish_non_exhaustive()
    }
}

impl fmt::Display for Envelope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}",
            self.version.as_str(),
            self.algorithm.as_str(),
            URL_SAFE_NO_PAD.encode(self.nonce),
            URL_SAFE_NO_PAD.encode(&self.ciphertext),
        )
    }
}

impl FromStr for Envelope {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        let mut parts = s.split(':');
        let (Some(version), Some(algorithm), Some(nonce), Some(ciphertext), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Error::MalformedEnvelope("区切りの数が違います"));
        };

        let version = match version {
            "v1" => Version::V1,
            _ => return Err(Error::UnsupportedEnvelope("version")),
        };
        let algorithm = match algorithm {
            "xchacha20poly1305" => Algorithm::XChaCha20Poly1305,
            _ => return Err(Error::UnsupportedEnvelope("algorithm")),
        };
        let nonce: [u8; NONCE_LEN] = URL_SAFE_NO_PAD
            .decode(nonce)
            .map_err(|_| Error::MalformedEnvelope("nonce が base64url ではありません"))?
            .try_into()
            .map_err(|_| Error::InvalidLength {
                what: "nonce",
                expected: NONCE_LEN,
            })?;
        let ciphertext = URL_SAFE_NO_PAD
            .decode(ciphertext)
            .map_err(|_| Error::MalformedEnvelope("暗号文が base64url ではありません"))?;
        if ciphertext.len() < TAG_LEN {
            return Err(Error::MalformedEnvelope("暗号文が認証タグより短いです"));
        }

        Ok(Self {
            version,
            algorithm,
            nonce,
            ciphertext,
        })
    }
}

/// 新しいランダム nonce で暗号化する。
pub fn encrypt(key: &SymmetricKey, plaintext: &[u8], aad: &Aad) -> Result<Envelope> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut nonce).map_err(|_| Error::Random)?;
    encrypt_with_nonce(key, &nonce, plaintext, aad)
}

/// nonce を指定して暗号化する。
///
/// **golden vector の検証専用。** 同じ鍵で nonce を使い回すと機密性が失われるので、
/// 通常の暗号化では必ず [`encrypt`] を使う。
pub fn encrypt_with_nonce(
    key: &SymmetricKey,
    nonce: &[u8; NONCE_LEN],
    plaintext: &[u8],
    aad: &Aad,
) -> Result<Envelope> {
    let version = Version::V1;
    let algorithm = Algorithm::XChaCha20Poly1305;
    let aad_bytes = aad.to_bytes(version, algorithm);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let ciphertext = cipher
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| Error::Encryption)?;
    Ok(Envelope {
        version,
        algorithm,
        nonce: *nonce,
        ciphertext,
    })
}

/// エンベロープを復号する。AAD が暗号化時と一致しなければ失敗する。
pub fn decrypt(key: &SymmetricKey, envelope: &Envelope, aad: &Aad) -> Result<Plaintext> {
    let aad_bytes = aad.to_bytes(envelope.version, envelope.algorithm);
    let cipher = XChaCha20Poly1305::new(key.as_bytes().into());
    let plaintext = cipher
        .decrypt(
            XNonce::from_slice(&envelope.nonce),
            Payload {
                msg: &envelope.ciphertext,
                aad: &aad_bytes,
            },
        )
        .map_err(|_| Error::Decryption)?;
    Ok(Plaintext::new(plaintext))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SymmetricKey {
        SymmetricKey::from_bytes([7u8; 32])
    }

    fn aad() -> Aad {
        Aad::new("vault-1", "item-1", RecordKind::Item)
    }

    #[test]
    fn round_trip() {
        let env = encrypt(&key(), b"hello serk", &aad()).unwrap();
        let pt = decrypt(&key(), &env, &aad()).unwrap();
        assert_eq!(pt.as_bytes(), b"hello serk");
    }

    #[test]
    fn round_trip_through_string() {
        let env = encrypt(&key(), b"", &aad()).unwrap();
        let s = env.to_string();
        assert!(s.starts_with("v1:xchacha20poly1305:"));
        let parsed: Envelope = s.parse().unwrap();
        assert_eq!(parsed, env);
        assert_eq!(decrypt(&key(), &parsed, &aad()).unwrap().as_bytes(), b"");
    }

    #[test]
    fn random_nonce_differs_each_time() {
        let a = encrypt(&key(), b"same", &aad()).unwrap();
        let b = encrypt(&key(), b"same", &aad()).unwrap();
        assert_ne!(a.nonce, b.nonce);
        assert_ne!(a.ciphertext, b.ciphertext);
    }

    #[test]
    fn detects_tampered_aad() {
        let env = encrypt(&key(), b"secret", &aad()).unwrap();
        let cases = [
            Aad::new("vault-2", "item-1", RecordKind::Item),
            Aad::new("vault-1", "item-2", RecordKind::Item),
            Aad::new("vault-1", "item-1", RecordKind::ItemRevision),
            Aad::new("vault-1", "item-1", RecordKind::VaultKeyWrap),
            // 境界をずらした偽装（"vault-1" + "item-1" と "vault-1i" + "tem-1"）
            Aad::new("vault-1i", "tem-1", RecordKind::Item),
        ];
        for tampered in cases {
            assert_eq!(
                decrypt(&key(), &env, &tampered),
                Err(Error::Decryption),
                "{tampered:?}"
            );
        }
    }

    #[test]
    fn detects_tampered_ciphertext_and_wrong_key() {
        let mut env = encrypt(&key(), b"secret", &aad()).unwrap();
        let wrong = SymmetricKey::from_bytes([8u8; 32]);
        assert_eq!(decrypt(&wrong, &env, &aad()), Err(Error::Decryption));

        env.ciphertext[0] ^= 1;
        assert_eq!(decrypt(&key(), &env, &aad()), Err(Error::Decryption));
    }

    #[test]
    fn rejects_malformed_or_unsupported_strings() {
        assert!(matches!(
            "v1:xchacha20poly1305:AAAA".parse::<Envelope>(),
            Err(Error::MalformedEnvelope(_))
        ));
        assert_eq!(
            "v9:xchacha20poly1305:AAAA:AAAA".parse::<Envelope>(),
            Err(Error::UnsupportedEnvelope("version"))
        );
        assert_eq!(
            "v1:aes256gcm:AAAA:AAAA".parse::<Envelope>(),
            Err(Error::UnsupportedEnvelope("algorithm"))
        );
        assert!(matches!(
            "v1:xchacha20poly1305:AAAA:AAAAAAAAAAAAAAAAAAAAAAAAAA".parse::<Envelope>(),
            Err(Error::InvalidLength { what: "nonce", .. })
        ));
    }

    #[test]
    fn parse_errors_do_not_echo_input() {
        // 暗号文の代わりに同じ形の平文を誤って渡しても、エラーに入力が残らない。
        for input in [
            "API_TOKEN:hunter2:AAAA:AAAA",
            "v1:hunter2:AAAA:AAAA",
            "v1:xchacha20poly1305:hunter2!:AAAA",
            "hunter2",
        ] {
            let err = input.parse::<Envelope>().unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("API_TOKEN"), "{shown}");
        }
    }

    #[test]
    fn debug_does_not_print_ciphertext_bytes() {
        let env = encrypt(&key(), b"secret", &aad()).unwrap();
        let shown = format!("{env:?}");
        assert!(shown.contains("ciphertext_len"));
        assert!(!shown.contains("nonce"));
    }
}
