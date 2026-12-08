//! 汎用アイテムペイロード（ADR 0008）とその暗号化・復号。
//!
//! ペイロードはクライアント側で JSON にしてから Vault Key で暗号化する。AAD は
//! `record_kind = item`・`vault_id`・`item_id` で、別のアイテムや別の Vault の暗号文と
//! 差し替えられたら復号に失敗する。
//!
//! ## 履歴スナップショットの AAD
//!
//! サーバはゼロ知識なので、更新前の暗号文を作り直せない。`item_revisions` には更新前の
//! アイテム本体の暗号文がそのまま入るので、履歴も [`decrypt_item`] で復号する
//! （AAD は `record_kind = item`）。ADR 0008 が書く `record_kind = item_revision` と
//! `revision_number` を AAD に含める形は、クライアントが更新時に履歴用の暗号文を
//! 作り直して送る方式に変えるときに入れる。

use core::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::envelope::{Aad, Envelope, RecordKind, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::keys::SymmetricKey;

/// 現在のペイロードのスキーマバージョン。
pub const ITEM_SCHEMA_VERSION: u32 = 1;

/// フィールドの型。未知の型は [`FieldType::Other`] として保ち、書き戻しても失わない。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum FieldType {
    #[default]
    Text,
    Hidden,
    Url,
    Totp,
    Multiline,
    SshKey,
    Other(String),
}

impl FieldType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Text => "text",
            Self::Hidden => "hidden",
            Self::Url => "url",
            Self::Totp => "totp",
            Self::Multiline => "multiline",
            Self::SshKey => "ssh_key",
            Self::Other(s) => s,
        }
    }

    fn parse(s: String) -> Self {
        match s.as_str() {
            "text" => Self::Text,
            "hidden" => Self::Hidden,
            "url" => Self::Url,
            "totp" => Self::Totp,
            "multiline" => Self::Multiline,
            "ssh_key" => Self::SshKey,
            _ => Self::Other(s),
        }
    }
}

impl Serialize for FieldType {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for FieldType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        String::deserialize(deserializer).map(Self::parse)
    }
}

/// 1 つのフィールド。`value` が秘密の値。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    pub value: String,
    #[serde(rename = "type", default)]
    #[zeroize(skip)]
    pub field_type: FieldType,
    /// 上書き禁止のフラグ（テンプレート展開などで値を書き換えない）。
    #[serde(default)]
    pub protected: bool,
}

impl fmt::Debug for Field {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Field")
            .field("name", &self.name)
            .field("type", &self.field_type)
            .field("protected", &self.protected)
            .finish_non_exhaustive()
    }
}

/// フィールドのまとまり。名前の無い既定のセクションは `name` を空にする。
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Section {
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub fields: Vec<Field>,
}

impl fmt::Debug for Section {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section")
            .field("name", &self.name)
            .field("fields", &self.fields)
            .finish()
    }
}

/// 暗号化されるアイテム本体。ドロップ時にゼロ化される。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemPayload {
    pub schema_version: u32,
    /// アイテム種別（`secret_bundle`、`api_credential`、`ssh_key`、`recovery` など）。
    pub kind: String,
    pub title: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub sections: Vec<Section>,
}

impl ItemPayload {
    /// 現在のスキーマバージョンで空のアイテムを作る。
    pub fn new(kind: impl Into<String>, title: impl Into<String>) -> Self {
        Self {
            schema_version: ITEM_SCHEMA_VERSION,
            kind: kind.into(),
            title: title.into(),
            tags: Vec::new(),
            notes: String::new(),
            sections: Vec::new(),
        }
    }

    /// セクション名とフィールド名でフィールドを探す。
    pub fn field(&self, section: &str, name: &str) -> Option<&Field> {
        self.sections
            .iter()
            .filter(|s| s.name == section)
            .flat_map(|s| s.fields.iter())
            .find(|f| f.name == name)
    }
}

impl fmt::Debug for ItemPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemPayload")
            .field("schema_version", &self.schema_version)
            .field("kind", &self.kind)
            .field("sections", &self.sections.len())
            .finish_non_exhaustive()
    }
}

fn item_aad(vault_id: &str, item_id: &str) -> Aad {
    Aad::new(vault_id, item_id, RecordKind::Item)
}

/// アイテムを Vault Key で暗号化する。
pub fn encrypt_item(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    payload: &ItemPayload,
) -> Result<Envelope> {
    if payload.schema_version > ITEM_SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema(payload.schema_version));
    }
    let json = Zeroizing::new(serde_json::to_vec(payload).map_err(|_| Error::MalformedPayload)?);
    encrypt(vault_key, &json, &item_aad(vault_id, item_id))
}

/// アイテム（または履歴スナップショット）を復号する。
pub fn decrypt_item(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    envelope: &Envelope,
) -> Result<ItemPayload> {
    let plaintext = decrypt(vault_key, envelope, &item_aad(vault_id, item_id))?;
    let payload: ItemPayload =
        serde_json::from_slice(plaintext.as_bytes()).map_err(|_| Error::MalformedPayload)?;
    if payload.schema_version == 0 || payload.schema_version > ITEM_SCHEMA_VERSION {
        return Err(Error::UnsupportedSchema(payload.schema_version));
    }
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vault_key() -> SymmetricKey {
        SymmetricKey::from_bytes([9u8; 32])
    }

    fn sample() -> ItemPayload {
        let mut item = ItemPayload::new("api_credential", "Example API");
        item.tags = vec!["dev".into()];
        item.notes = "rotation: monthly".into();
        item.sections = vec![Section {
            name: String::new(),
            fields: vec![
                Field {
                    name: "API_TOKEN".into(),
                    value: "hunter2".into(),
                    field_type: FieldType::Hidden,
                    protected: true,
                },
                Field {
                    name: "endpoint".into(),
                    value: "https://api.example.com".into(),
                    field_type: FieldType::Other("custom_kind".into()),
                    protected: false,
                },
            ],
        }];
        item
    }

    #[test]
    fn round_trip() {
        let env = encrypt_item(&vault_key(), "v1", "i1", &sample()).unwrap();
        let back = decrypt_item(&vault_key(), "v1", "i1", &env).unwrap();
        assert_eq!(back, sample());
        let token = back.field("", "API_TOKEN").unwrap();
        assert_eq!(token.value, "hunter2");
        assert!(token.protected);
        assert_eq!(
            back.field("", "endpoint").unwrap().field_type,
            FieldType::Other("custom_kind".into())
        );
    }

    #[test]
    fn json_shape_uses_type_key_and_defaults() {
        let json = r#"{"schema_version":1,"kind":"secure_note","title":"t",
            "sections":[{"fields":[{"name":"a","value":"b","type":"ssh_key"}]}]}"#;
        let item: ItemPayload = serde_json::from_str(json).unwrap();
        let field = &item.sections[0].fields[0];
        assert_eq!(field.field_type, FieldType::SshKey);
        assert!(!field.protected);
        assert!(item.tags.is_empty());
        let out = serde_json::to_string(&item).unwrap();
        assert!(out.contains(r#""type":"ssh_key""#));
    }

    #[test]
    fn detects_tampering_and_transplant() {
        let env = encrypt_item(&vault_key(), "v1", "i1", &sample()).unwrap();
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i2", &env),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item(&vault_key(), "v2", "i1", &env),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item(&SymmetricKey::from_bytes([1u8; 32]), "v1", "i1", &env),
            Err(Error::Decryption)
        );
        let mut tampered = env.clone();
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x80;
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", &tampered),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn rejects_future_schema_and_non_json() {
        let mut item = sample();
        item.schema_version = ITEM_SCHEMA_VERSION + 1;
        assert_eq!(
            encrypt_item(&vault_key(), "v1", "i1", &item).unwrap_err(),
            Error::UnsupportedSchema(ITEM_SCHEMA_VERSION + 1)
        );

        let env = encrypt(&vault_key(), b"not json hunter2", &item_aad("v1", "i1")).unwrap();
        let err = decrypt_item(&vault_key(), "v1", "i1", &env).unwrap_err();
        assert_eq!(err, Error::MalformedPayload);
        assert!(!format!("{err} {err:?}").contains("hunter2"));
    }

    #[test]
    fn debug_does_not_leak_values() {
        let shown = format!("{:?}", sample());
        assert!(!shown.contains("hunter2"));
        assert!(!shown.contains("rotation"));
        let field_shown = format!("{:?}", sample().sections[0].fields[0]);
        assert!(!field_shown.contains("hunter2"));
        assert!(field_shown.contains("API_TOKEN"));
    }
}
