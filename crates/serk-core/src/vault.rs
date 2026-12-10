//! Vault Key の生成・ラップと、Vault の暗号化メタデータ（ADR 0003 / 0006）。
//!
//! - Vault Key は Vault ごとのデータ暗号化鍵で、アイテム本体と履歴を暗号化する
//! - Vault Key は Master Key でラップしてサーバへ預ける。AAD は
//!   `record_kind = vault-key`・`vault_id`・`item_id = ""` とし、別の Vault のラップ済み鍵と
//!   差し替えられたら復号に失敗する
//! - Vault の名前・説明・高機密の印も Vault Key で暗号化する（`record_kind = vault-meta`）。
//!   サーバは高機密かどうかを平文で知らない（#125）

use core::fmt;

use serde::de::Error as _;
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::{Aad, Envelope, RecordKind, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::json::{RawObject, UnknownFields, unescape};
use crate::keys::{AccountKey, MasterKey, SymmetricKey};

/// Vault Key とメタデータの AAD で `item_id` の位置に置く値（空文字列）。
const NO_ITEM: &str = "";

fn wrap_aad(vault_id: &str, key_epoch: u64) -> Aad {
    Aad::vault_key(vault_id, key_epoch)
}

fn metadata_aad(vault_id: &str) -> Aad {
    Aad::new(vault_id, NO_ITEM, RecordKind::VaultMetadata)
}

/// CSPRNG で新しい Vault Key を作る。
pub fn generate_vault_key() -> Result<SymmetricKey> {
    SymmetricKey::generate()
}

/// Vault Key を Master Key でラップする。
///
/// `key_epoch` は鍵の世代（Vault の作成で 1、ローテーションのたびに 1 増える。ADR 0013）。
pub fn wrap_vault_key(
    master_key: &MasterKey,
    vault_id: &str,
    key_epoch: u64,
    vault_key: &SymmetricKey,
) -> Result<Envelope> {
    encrypt(
        &master_key.as_symmetric_key(),
        vault_key.as_bytes(),
        &wrap_aad(vault_id, key_epoch),
    )
}

/// ラップ済みの Vault Key を Master Key で取り出す。
///
/// Master Key・`vault_id`・鍵の世代・暗号文のいずれかが違えば [`Error::Decryption`] を返す。
/// 古い世代のラップ済み鍵を新しい世代として渡されたとき（鍵の巻き戻し）も取り出せない。
pub fn unwrap_vault_key(
    master_key: &MasterKey,
    vault_id: &str,
    key_epoch: u64,
    wrapped: &Envelope,
) -> Result<SymmetricKey> {
    let plaintext = decrypt(
        &master_key.as_symmetric_key(),
        wrapped,
        &wrap_aad(vault_id, key_epoch),
    )?;
    SymmetricKey::from_slice(plaintext.as_bytes())
}

/// Vault Key を Account Key でラップする（鍵の階層の版 2。ADR 0017 の 1）。
///
/// AAD は Master Key でラップするとき（[`wrap_vault_key`]）と同じ。どちらの鍵でラップしたかは、
/// アカウントの鍵の階層の版で決める。
pub fn wrap_vault_key_with_account_key(
    account_key: &AccountKey,
    vault_id: &str,
    key_epoch: u64,
    vault_key: &SymmetricKey,
) -> Result<Envelope> {
    encrypt(
        &account_key.as_symmetric_key(),
        vault_key.as_bytes(),
        &wrap_aad(vault_id, key_epoch),
    )
}

/// Account Key でラップした Vault Key を取り出す（鍵の階層の版 2）。
pub fn unwrap_vault_key_with_account_key(
    account_key: &AccountKey,
    vault_id: &str,
    key_epoch: u64,
    wrapped: &Envelope,
) -> Result<SymmetricKey> {
    let plaintext = decrypt(
        &account_key.as_symmetric_key(),
        wrapped,
        &wrap_aad(vault_id, key_epoch),
    )?;
    SymmetricKey::from_slice(plaintext.as_bytes())
}

/// Vault の名前・説明・高機密の印。サーバには暗号文だけを渡す。
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct VaultMetadata {
    pub name: String,
    pub description: String,
    /// 高機密の Vault の印（#125）。画面の表示と、常駐エージェントのポリシー（ADR 0004 の
    /// `require_prompt_every_time`）を作る元にだけ使い、守りの判定には使わない。
    ///
    /// 偽のときは JSON に書かない（印の無い Vault の平文は、印を足す前と同じバイト列のまま）。
    /// 印の無い暗号文は偽として読む。
    pub sensitive: bool,
    /// このクライアントが知らない欄（#143）。読んだまま控え、暗号化し直すときに書き戻す。
    pub extra: UnknownFields,
}

impl Serialize for VaultMetadata {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("description", &self.description)?;
        if self.sensitive {
            map.serialize_entry("sensitive", &true)?;
        }
        self.extra.serialize_into(&mut map)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for VaultMetadata {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let mut raw = RawObject::deserialize(deserializer)?;
        let invalid = || D::Error::custom("Vault メタデータの文字列が不正です");
        let name = raw
            .take("name")
            .ok_or_else(|| D::Error::missing_field("name"))?;
        let description = raw.take_opt("description");
        let sensitive = match raw.take("sensitive") {
            Some(v) => serde_json::from_str::<bool>(v.get())
                .map_err(|_| D::Error::custom("sensitive は真偽値にしてください"))?,
            None => false,
        };
        // 展開した値はすぐにゼロ化される構造体へ入れ、途中で失敗しても構造体ごと消す。
        let mut out = Self {
            name: String::new(),
            description: String::new(),
            sensitive,
            extra: UnknownFields::default(),
        };
        out.name = unescape(name).ok_or_else(invalid)?;
        out.description = match description {
            Some(d) => unescape(d).ok_or_else(invalid)?,
            None => String::new(),
        };
        out.extra = raw.into_unknown();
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
        let wrapped = wrap_vault_key(&master(), "vault-a", 1, &vk).unwrap();
        let back = unwrap_vault_key(&master(), "vault-a", 1, &wrapped).unwrap();
        assert_eq!(back, vk);
    }

    #[test]
    fn unwrap_binds_the_key_epoch() {
        // 世代 1 のラップ済み鍵を、世代 2 として渡されたら取り出せない（鍵の巻き戻しの検知）。
        let old = generate_vault_key().unwrap();
        let wrapped = wrap_vault_key(&master(), "vault-a", 1, &old).unwrap();
        assert_eq!(
            unwrap_vault_key(&master(), "vault-a", 2, &wrapped),
            Err(Error::Decryption)
        );
        // 世代の無い AAD（以前の形式）とも区別する。
        let unversioned = Aad::new("vault-a", "", RecordKind::VaultKeyWrap);
        assert_eq!(
            decrypt(&master().as_symmetric_key(), &wrapped, &unversioned),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn unwrap_rejects_other_vault_wrong_key_and_tampering() {
        let vk = generate_vault_key().unwrap();
        let wrapped = wrap_vault_key(&master(), "vault-a", 1, &vk).unwrap();

        // 別の Vault へ移植したラップ済み鍵は取り出せない。
        assert_eq!(
            unwrap_vault_key(&master(), "vault-b", 1, &wrapped),
            Err(Error::Decryption)
        );
        // 別の Master Key では取り出せない。
        assert_eq!(
            unwrap_vault_key(&MasterKey::from_bytes([4u8; 32]), "vault-a", 1, &wrapped),
            Err(Error::Decryption)
        );
        // 暗号文の改ざんを検知する。
        let mut tampered = wrapped.clone();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            unwrap_vault_key(&master(), "vault-a", 1, &tampered),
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
            sensitive: true,
            extra: Default::default(),
        };
        let env = encrypt_vault_metadata(&vk, "vault-a", &meta).unwrap();
        assert_eq!(decrypt_vault_metadata(&vk, "vault-a", &env).unwrap(), meta);
        assert_eq!(
            decrypt_vault_metadata(&vk, "vault-b", &env),
            Err(Error::Decryption)
        );
        assert!(!format!("{meta:?}").contains("dev"));
    }

    #[test]
    fn sensitive_mark_defaults_to_false_and_is_written_only_when_set() {
        // 印を足す前の平文（印が無い）は、偽として読む。
        let old: VaultMetadata =
            serde_json::from_str(r#"{"name":"dev","description":""}"#).unwrap();
        assert!(!old.sensitive);
        // 偽のときは書かない（印の無い Vault の平文は、足す前と同じ）。
        assert_eq!(
            serde_json::to_string(&old).unwrap(),
            r#"{"name":"dev","description":""}"#
        );
        let marked: VaultMetadata =
            serde_json::from_str(r#"{"name":"prod","description":"","sensitive":true}"#).unwrap();
        assert!(marked.sensitive);
        assert_eq!(
            serde_json::to_string(&marked).unwrap(),
            r#"{"name":"prod","description":"","sensitive":true}"#
        );
        // 真偽値でない印は読まない。
        for bad in [
            r#"{"name":"a","sensitive":1}"#,
            r#"{"name":"a","sensitive":"true"}"#,
            r#"{"name":"a","sensitive":null}"#,
        ] {
            assert!(serde_json::from_str::<VaultMetadata>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unknown_fields_are_kept_hidden_and_zeroized() {
        let mut meta: VaultMetadata = serde_json::from_str(
            r#"{"name":"dev","description":"","future_secret":"s3cr3t","k\u0065y":1}"#,
        )
        .unwrap();
        assert_eq!(meta.extra.len(), 2);
        // Debug には知らない欄の値を出さない
        assert!(!format!("{meta:?}").contains("s3cr3t"));
        assert!(!format!("{:?}", meta.extra).contains("s3cr3t"));
        // 暗号化して戻しても残る（エスケープした名前は展開した名前で書く）
        let vk = generate_vault_key().unwrap();
        let env = encrypt_vault_metadata(&vk, "v", &meta).unwrap();
        let back = decrypt_vault_metadata(&vk, "v", &env).unwrap();
        assert_eq!(
            serde_json::to_string(&back).unwrap(),
            r#"{"name":"dev","description":"","future_secret":"s3cr3t","key":1}"#
        );
        meta.zeroize();
        assert!(meta.extra.is_empty());
        // 同じ名前の欄は後の値を採る（JS の JSON.parse と同じ）。知らない欄の位置は最初のまま
        let dup: VaultMetadata =
            serde_json::from_str(r#"{"x":1,"name":"a","x":2,"name":"b"}"#).unwrap();
        assert_eq!(dup.name, "b");
        assert_eq!(
            serde_json::to_string(&dup).unwrap(),
            r#"{"name":"b","description":"","x":2}"#
        );
        // オブジェクトでない JSON（配列の形）は読まない（意図して読まなくした）
        for bad in [r#"["a",""]"#, r#"{"description":""}"#] {
            assert!(serde_json::from_str::<VaultMetadata>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn many_unknown_fields_are_read_in_linear_time() {
        // 1.5 MiB の暗号文に収まる大きさ。欄ごとに前の欄すべてと比べると、ここで数秒かかる
        let mut json = String::from(r#"{"name":"a""#);
        for i in 0..100_000 {
            json.push_str(&format!(r#","f{i}":0"#));
        }
        json.push('}');
        let started = std::time::Instant::now();
        let meta: VaultMetadata = serde_json::from_str(&json).unwrap();
        assert_eq!(meta.extra.len(), 100_000);
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }
}
