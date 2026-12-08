//! Vault Key の生成・ラップと、Vault の暗号化メタデータ（ADR 0003 / 0006）。
//!
//! - Vault Key は Vault ごとのデータ暗号化鍵で、アイテム本体と履歴を暗号化する
//! - Vault Key は Master Key でラップしてサーバへ預ける。AAD は
//!   `record_kind = vault-key`・`vault_id`・`item_id = ""` とし、別の Vault のラップ済み鍵と
//!   差し替えられたら復号に失敗する
//! - Vault の名前・説明も Vault Key で暗号化する（`record_kind = vault-meta`）

use core::fmt;

use serde::de::Error as _;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::value::RawValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::{Aad, Envelope, RecordKind, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::json::unescape;
use crate::keys::{MasterKey, SymmetricKey};

/// Vault Key とメタデータの AAD で `item_id` の位置に置く値（空文字列）。
const NO_ITEM: &str = "";

fn wrap_aad(vault_id: &str) -> Aad {
    Aad::new(vault_id, NO_ITEM, RecordKind::VaultKeyWrap)
}

fn metadata_aad(vault_id: &str) -> Aad {
    Aad::new(vault_id, NO_ITEM, RecordKind::VaultMetadata)
}

/// CSPRNG で新しい Vault Key を作る。
pub fn generate_vault_key() -> Result<SymmetricKey> {
    SymmetricKey::generate()
}

/// Vault Key を Master Key でラップする。
pub fn wrap_vault_key(
    master_key: &MasterKey,
    vault_id: &str,
    vault_key: &SymmetricKey,
) -> Result<Envelope> {
    encrypt(
        &master_key.as_symmetric_key(),
        vault_key.as_bytes(),
        &wrap_aad(vault_id),
    )
}

/// ラップ済みの Vault Key を Master Key で取り出す。
///
/// Master Key・`vault_id`・暗号文のいずれかが違えば [`Error::Decryption`] を返す。
pub fn unwrap_vault_key(
    master_key: &MasterKey,
    vault_id: &str,
    wrapped: &Envelope,
) -> Result<SymmetricKey> {
    let plaintext = decrypt(&master_key.as_symmetric_key(), wrapped, &wrap_aad(vault_id))?;
    SymmetricKey::from_slice(plaintext.as_bytes())
}

/// Vault の名前と説明。サーバには暗号文だけを渡す。
#[derive(Clone, PartialEq, Eq, Serialize, Zeroize, ZeroizeOnDrop)]
pub struct VaultMetadata {
    pub name: String,
    pub description: String,
}

/// `VaultMetadata` の JSON の形。文字列は展開せずに入力から借用する（[`crate::json`]）。
#[derive(Deserialize)]
struct RawVaultMetadata<'a> {
    #[serde(borrow)]
    name: &'a RawValue,
    #[serde(borrow, default)]
    description: Option<&'a RawValue>,
}

impl<'de> Deserialize<'de> for VaultMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = RawVaultMetadata::deserialize(deserializer)?;
        // 展開した値はすぐにゼロ化される構造体へ入れ、途中で失敗しても構造体ごと消す。
        let mut out = Self {
            name: String::new(),
            description: String::new(),
        };
        let invalid = || D::Error::custom("Vault メタデータの文字列が不正です");
        out.name = unescape(raw.name).ok_or_else(invalid)?;
        out.description = match raw.description {
            Some(d) => unescape(d).ok_or_else(invalid)?,
            None => String::new(),
        };
        Ok(out)
    }
}

impl fmt::Debug for VaultMetadata {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("VaultMetadata(**redacted**)")
    }
}

/// Vault のメタデータを Vault Key で暗号化する。
pub fn encrypt_vault_metadata(
    vault_key: &SymmetricKey,
    vault_id: &str,
    metadata: &VaultMetadata,
) -> Result<Envelope> {
    let json = crate::json::to_vec_zeroizing(metadata)?;
    encrypt(vault_key, &json, &metadata_aad(vault_id))
}

/// Vault のメタデータを復号する。
pub fn decrypt_vault_metadata(
    vault_key: &SymmetricKey,
    vault_id: &str,
    envelope: &Envelope,
) -> Result<VaultMetadata> {
    let plaintext = decrypt(vault_key, envelope, &metadata_aad(vault_id))?;
    serde_json::from_slice(plaintext.as_bytes()).map_err(|_| Error::MalformedPayload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master() -> MasterKey {
        MasterKey::from_bytes([3u8; 32])
    }

    #[test]
    fn wrap_and_unwrap_round_trip() {
        let vk = generate_vault_key().unwrap();
        let wrapped = wrap_vault_key(&master(), "vault-a", &vk).unwrap();
        let back = unwrap_vault_key(&master(), "vault-a", &wrapped).unwrap();
        assert_eq!(back, vk);
    }

    #[test]
    fn unwrap_rejects_other_vault_wrong_key_and_tampering() {
        let vk = generate_vault_key().unwrap();
        let wrapped = wrap_vault_key(&master(), "vault-a", &vk).unwrap();

        // 別の Vault へ移植したラップ済み鍵は取り出せない。
        assert_eq!(
            unwrap_vault_key(&master(), "vault-b", &wrapped),
            Err(Error::Decryption)
        );
        // 別の Master Key では取り出せない。
        assert_eq!(
            unwrap_vault_key(&MasterKey::from_bytes([4u8; 32]), "vault-a", &wrapped),
            Err(Error::Decryption)
        );
        // 暗号文の改ざんを検知する。
        let mut tampered = wrapped.clone();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            unwrap_vault_key(&master(), "vault-a", &tampered),
            Err(Error::Decryption)
        );
        // 同じ鍵・同じ ID でも、アイテム用の暗号文として読めない（種別の差し替えの検知）。
        let item_aad = Aad::new("vault-a", "", RecordKind::Item);
        assert_eq!(
            decrypt(&master().as_symmetric_key(), &wrapped, &item_aad),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn metadata_round_trip_and_binding() {
        let vk = generate_vault_key().unwrap();
        let meta = VaultMetadata {
            name: "dev".into(),
            description: "開発用".into(),
        };
        let env = encrypt_vault_metadata(&vk, "vault-a", &meta).unwrap();
        assert_eq!(decrypt_vault_metadata(&vk, "vault-a", &env).unwrap(), meta);
        assert_eq!(
            decrypt_vault_metadata(&vk, "vault-b", &env),
            Err(Error::Decryption)
        );
        assert!(!format!("{meta:?}").contains("dev"));
    }
}
