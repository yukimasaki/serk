//! 汎用アイテムペイロード（ADR 0008）とその暗号化・復号。
//!
//! ペイロードはクライアント側で JSON にしてから Vault Key で暗号化する。AAD は
//! `record_kind = item`・`vault_id`・`item_id` と、アイテムの版番号（サーバの `revision`）で、
//! 別のアイテムや別の Vault の暗号文と差し替えられたら復号に失敗する。古い版の暗号文を
//! 新しい版番号で返されたとき（巻き戻し）も復号に失敗する（ADR 0006 / 0008）。
//!
//! ## 履歴スナップショットの AAD
//!
//! サーバはゼロ知識なので、更新前の暗号文を作り直せない。そこでクライアントは更新のときに、
//! 更新前の中身を `record_kind = item_revision` と版番号（更新前の `revision`）を AAD に含めて
//! 暗号化し直し、新しい中身と一緒に送る（[`encrypt_item_revision`]）。サーバが別の世代や
//! 現行の暗号文を履歴として返しても、[`decrypt_item_revision`] が検知する。

use core::fmt;

use serde::de::Error as _;
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::value::RawValue;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::envelope::{Aad, Envelope, decrypt, encrypt};
use crate::error::{Error, Result};
use crate::json::{RawObject, UnknownFields, unescape};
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

    /// 展開した型名から作る。既知の型なら、型名の文字列はゼロ化してから捨てる。
    fn parse(s: String) -> Self {
        let known = match s.as_str() {
            "text" => Some(Self::Text),
            "hidden" => Some(Self::Hidden),
            "url" => Some(Self::Url),
            "totp" => Some(Self::Totp),
            "multiline" => Some(Self::Multiline),
            "ssh_key" => Some(Self::SshKey),
            _ => None,
        };
        match known {
            Some(t) => {
                let mut s = s;
                s.zeroize();
                t
            }
            None => Self::Other(s),
        }
    }
}

/// 未知の型名（[`FieldType::Other`]）も、復号したペイロードの一部としてゼロ化する。
impl Zeroize for FieldType {
    fn zeroize(&mut self) {
        if let Self::Other(s) = self {
            s.zeroize();
        }
    }
}

impl Drop for FieldType {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for FieldType {}

impl Serialize for FieldType {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// `serde_json` の `from_slice` / `from_str` で読む（[`crate::json`] と同じく、型名を入力から
/// 借用して展開し、ゼロ化されない作業用バッファを使わない）。
impl<'de> Deserialize<'de> for FieldType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        let raw = <&'de RawValue>::deserialize(deserializer)?;
        unescape(raw)
            .map(Self::parse)
            .ok_or_else(|| D::Error::custom("フィールドの型が文字列ではありません"))
    }
}

/// 1 つのフィールド。`value` が秘密の値。
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Field {
    pub name: String,
    pub value: String,
    pub field_type: FieldType,
    /// 上書き禁止のフラグ（テンプレート展開などで値を書き換えない）。
    pub protected: bool,
    /// このクライアントが知らない欄（#143）。読んだまま控え、暗号化し直すときに書き戻す。
    pub extra: UnknownFields,
}

impl Serialize for Field {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("value", &self.value)?;
        map.serialize_entry("type", &self.field_type)?;
        map.serialize_entry("protected", &self.protected)?;
        self.extra.serialize_into(&mut map)?;
        map.end()
    }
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
#[derive(Clone, PartialEq, Eq, Default, Zeroize, ZeroizeOnDrop)]
pub struct Section {
    pub name: String,
    pub fields: Vec<Field>,
    /// このクライアントが知らない欄（#143）。
    pub extra: UnknownFields,
}

impl Serialize for Section {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("fields", &self.fields)?;
        self.extra.serialize_into(&mut map)?;
        map.end()
    }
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
///
/// JSON からは `serde_json::from_slice` / `from_str` で読む（文字列を入力から借用して展開する
/// ため、`from_reader` や `from_value` では読めない）。読み方は [`crate::json`] を参照。
#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct ItemPayload {
    pub schema_version: u32,
    /// アイテム種別（`secret_bundle`、`api_credential`、`ssh_key`、`recovery` など）。
    pub kind: String,
    pub title: String,
    pub tags: Vec<String>,
    pub notes: String,
    pub sections: Vec<Section>,
    /// このクライアントが知らない欄（#143）。
    pub extra: UnknownFields,
}

impl Serialize for ItemPayload {
    fn serialize<S: Serializer>(&self, serializer: S) -> core::result::Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("schema_version", &self.schema_version)?;
        map.serialize_entry("kind", &self.kind)?;
        map.serialize_entry("title", &self.title)?;
        map.serialize_entry("tags", &self.tags)?;
        map.serialize_entry("notes", &self.notes)?;
        map.serialize_entry("sections", &self.sections)?;
        self.extra.serialize_into(&mut map)?;
        map.end()
    }
}

// ---------------------------------------------------------------------------
// JSON からの読み込み（ゼロ化できない一時コピーを作らない）
// ---------------------------------------------------------------------------

/// JSON の値を型どおりに読む（入力から借用したまま。失敗は `None`）。
fn parse<'a, T: Deserialize<'a>>(raw: &'a RawValue) -> Option<T> {
    serde_json::from_str(raw.get()).ok()
}

/// 省略できる文字列の欄（無い・`null` なら空）。
fn unescape_opt(raw: Option<&RawValue>) -> Option<String> {
    raw.map_or_else(|| Some(String::new()), unescape)
}

/// JSON のオブジェクトを、ゼロ化される構造体へ 1 つずつ展開する。
///
/// 全体を入力から借用したまま読み、知っている欄を取り出して展開し、残りを知らない欄として控える
/// （#143）。展開した値はすぐに `ZeroizeOnDrop` の構造体のフィールドへ入れるので、途中で失敗しても
/// 構造体ごとゼロ化される。省略できる欄と `null` の扱いは、`derive(Deserialize)` の構造体だったころと
/// 同じ（文字列の欄は `null` を省略とみなし、配列・真偽値の欄は `null` を受け付けない）。
fn field_from(raw: &RawValue) -> Option<Field> {
    let mut obj: RawObject<'_> = parse(raw)?;
    let mut field = Field {
        name: String::new(),
        value: String::new(),
        field_type: FieldType::Text,
        protected: false,
        extra: UnknownFields::default(),
    };
    field.name = unescape(obj.take("name")?)?;
    field.value = unescape(obj.take("value")?)?;
    if let Some(t) = obj.take_opt("type") {
        field.field_type = FieldType::parse(unescape(t)?);
    }
    if let Some(p) = obj.take("protected") {
        field.protected = parse(p)?;
    }
    field.extra = obj.into_unknown();
    Some(field)
}

fn section_from(raw: &RawValue) -> Option<Section> {
    let mut obj: RawObject<'_> = parse(raw)?;
    let fields: Vec<&RawValue> = match obj.take("fields") {
        Some(f) => parse(f)?,
        None => Vec::new(),
    };
    let mut section = Section {
        name: String::new(),
        fields: Vec::with_capacity(fields.len()),
        extra: UnknownFields::default(),
    };
    section.name = unescape_opt(obj.take_opt("name"))?;
    for f in fields {
        section.fields.push(field_from(f)?);
    }
    section.extra = obj.into_unknown();
    Some(section)
}

fn payload_from(mut obj: RawObject<'_>) -> Option<ItemPayload> {
    let schema_version: u32 = parse(obj.take("schema_version")?)?;
    let kind = obj.take("kind")?;
    let title = obj.take("title")?;
    let tags: Vec<&RawValue> = match obj.take("tags") {
        Some(t) => parse(t)?,
        None => Vec::new(),
    };
    let notes = obj.take_opt("notes");
    let sections: Vec<&RawValue> = match obj.take("sections") {
        Some(t) => parse(t)?,
        None => Vec::new(),
    };
    let mut out = ItemPayload {
        schema_version,
        kind: String::new(),
        title: String::new(),
        tags: Vec::with_capacity(tags.len()),
        notes: String::new(),
        sections: Vec::with_capacity(sections.len()),
        extra: UnknownFields::default(),
    };
    out.kind = unescape(kind)?;
    out.title = unescape(title)?;
    for tag in tags {
        out.tags.push(unescape(tag)?);
    }
    out.notes = unescape_opt(notes)?;
    for s in sections {
        out.sections.push(section_from(s)?);
    }
    out.extra = obj.into_unknown();
    Some(out)
}

impl<'de> Deserialize<'de> for ItemPayload {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        payload_from(RawObject::deserialize(deserializer)?)
            .ok_or_else(|| D::Error::custom("アイテムの文字列が不正です"))
    }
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
            extra: UnknownFields::default(),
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

/// アイテムを Vault Key で暗号化する。
///
/// `revision` は、この中身を保存したあとのアイテムの版番号（作成なら 1、更新なら
/// 更新前の版番号 + 1）。サーバが返す `revision` と一致しないと、あとで復号できない。
pub fn encrypt_item(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    revision: u64,
    payload: &ItemPayload,
) -> Result<Envelope> {
    encrypt_payload(vault_key, payload, &Aad::item(vault_id, item_id, revision))
}

/// 暗号化と復号で同じ範囲のスキーマバージョンだけを受け付ける。
fn check_schema(version: u32) -> Result<()> {
    if version == 0 || version > ITEM_SCHEMA_VERSION {
        Err(Error::UnsupportedSchema(version))
    } else {
        Ok(())
    }
}

fn encrypt_payload(vault_key: &SymmetricKey, payload: &ItemPayload, aad: &Aad) -> Result<Envelope> {
    check_schema(payload.schema_version)?;
    let json = crate::json::to_vec_zeroizing(payload)?;
    encrypt(vault_key, &json, aad)
}

fn decrypt_payload(
    vault_key: &SymmetricKey,
    envelope: &Envelope,
    aad: &Aad,
) -> Result<ItemPayload> {
    let plaintext = decrypt(vault_key, envelope, aad)?;
    let payload: ItemPayload =
        serde_json::from_slice(plaintext.as_bytes()).map_err(|_| Error::MalformedPayload)?;
    check_schema(payload.schema_version)?;
    Ok(payload)
}

/// 更新前の中身を、履歴スナップショットとして暗号化する。
///
/// `revision_number` は更新前のアイテムの版番号（`revision`）。履歴の版番号 N の中身は、
/// 版番号 N の現行のアイテムと同じになる。`record_kind` が違うので、現行と履歴の暗号文は
/// 取り違えられない。
pub fn encrypt_item_revision(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    revision_number: u64,
    payload: &ItemPayload,
) -> Result<Envelope> {
    encrypt_payload(
        vault_key,
        payload,
        &Aad::revision(vault_id, item_id, revision_number),
    )
}

/// 履歴スナップショットを復号する。版番号や種別が違えば [`Error::Decryption`]。
pub fn decrypt_item_revision(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    revision_number: u64,
    envelope: &Envelope,
) -> Result<ItemPayload> {
    decrypt_payload(
        vault_key,
        envelope,
        &Aad::revision(vault_id, item_id, revision_number),
    )
}

/// アイテムを復号する。
///
/// `revision` はサーバが返したアイテムの版番号。暗号文が別の版のもの（巻き戻し）や
/// 別のアイテムのものなら [`Error::Decryption`] になる。
pub fn decrypt_item(
    vault_key: &SymmetricKey,
    vault_id: &str,
    item_id: &str,
    revision: u64,
    envelope: &Envelope,
) -> Result<ItemPayload> {
    decrypt_payload(vault_key, envelope, &Aad::item(vault_id, item_id, revision))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::envelope::RecordKind;

    #[test]
    fn json_with_escapes_round_trips_and_broken_shapes_fail() {
        let mut item = ItemPayload::new("ssh_key", "deploy \"key\"");
        item.tags.push("a\\b".into());
        item.notes = "line1\nline2".into();
        item.sections.push(Section {
            name: "s".into(),
            fields: vec![Field {
                name: "PRIVATE".into(),
                value: "-----BEGIN-----\nabc\n-----END-----\n".into(),
                field_type: FieldType::SshKey,
                protected: true,
                extra: Default::default(),
            }],
            extra: Default::default(),
        });
        let json = crate::json::to_vec_zeroizing(&item).unwrap();
        let back: ItemPayload = serde_json::from_slice(&json).unwrap();
        assert!(back == item);

        // 秘密の値を読んだあとで、別のフィールドの型がおかしい。
        for broken in [
            r#"{"schema_version":1,"kind":"k","title":"t","sections":[{"fields":[{"name":"n","value":"secret\n","protected":"yes"}]}]}"#,
            r#"{"schema_version":1,"kind":"k","title":"t","sections":[{"fields":[{"name":"n","value":"secret"}]}],"tags":[1]}"#,
            r#"{"schema_version":"x","kind":"k","title":"t"}"#,
        ] {
            assert!(
                serde_json::from_str::<ItemPayload>(broken).is_err(),
                "{broken}"
            );
        }
    }

    /// 未知の型名も、エスケープを含めて読め、ゼロ化の対象になる。
    #[test]
    fn unknown_field_type_round_trips_and_is_zeroized() {
        let json = r#"{"schema_version":1,"kind":"k","title":"t","sections":[{"fields":[{"name":"n","value":"v","type":"x\u0041\ny"}]}]}"#;
        let item: ItemPayload = serde_json::from_str(json).unwrap();
        let field = item.field("", "n").unwrap();
        assert_eq!(field.field_type, FieldType::Other("xA\ny".into()));
        let again: ItemPayload =
            serde_json::from_slice(&crate::json::to_vec_zeroizing(&item).unwrap()).unwrap();
        assert!(again == item);

        let mut ty = field.field_type.clone();
        ty.zeroize();
        assert_eq!(ty, FieldType::Other(String::new()));
        // 既知の型名は既知の型になる。
        let known: FieldType = serde_json::from_str(r#""h\u0069dden""#).unwrap();
        assert_eq!(known, FieldType::Hidden);
    }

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
                    extra: Default::default(),
                },
                Field {
                    name: "endpoint".into(),
                    value: "https://api.example.com".into(),
                    field_type: FieldType::Other("custom_kind".into()),
                    protected: false,
                    extra: Default::default(),
                },
            ],
            extra: Default::default(),
        }];
        item
    }

    #[test]
    fn round_trip() {
        let env = encrypt_item(&vault_key(), "v1", "i1", 1, &sample()).unwrap();
        let back = decrypt_item(&vault_key(), "v1", "i1", 1, &env).unwrap();
        assert_eq!(back, sample());
        let token = back.field("", "API_TOKEN").unwrap();
        assert_eq!(token.value, "hunter2");
        assert!(token.protected);
        assert_eq!(
            back.field("", "endpoint").unwrap().field_type,
            FieldType::Other("custom_kind".into())
        );
    }

    /// カードの種類は新しい欄を作らず、`kind` と hidden のフィールドで表す（暗号化しても同じ形で戻る）。
    #[test]
    fn card_payload_round_trips() {
        let mut item = ItemPayload::new("card", "Example Card");
        item.sections.push(Section {
            name: String::new(),
            fields: vec![
                Field {
                    name: "number".into(),
                    value: "4111111111111111".into(),
                    field_type: FieldType::Hidden,
                    protected: false,
                    extra: Default::default(),
                },
                Field {
                    name: "security_code".into(),
                    value: "123".into(),
                    field_type: FieldType::Hidden,
                    protected: false,
                    extra: Default::default(),
                },
            ],
            extra: Default::default(),
        });
        let env = encrypt_item(&vault_key(), "v1", "c1", 1, &item).unwrap();
        let back = decrypt_item(&vault_key(), "v1", "c1", 1, &env).unwrap();
        assert_eq!(back, item);
        assert_eq!(back.kind, "card");
        assert_eq!(
            back.field("", "number").unwrap().field_type,
            FieldType::Hidden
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
        let env = encrypt_item(&vault_key(), "v1", "i1", 1, &sample()).unwrap();
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i2", 1, &env),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item(&vault_key(), "v2", "i1", 1, &env),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item(&SymmetricKey::from_bytes([1u8; 32]), "v1", "i1", 1, &env),
            Err(Error::Decryption)
        );
        let mut tampered = env.clone();
        let last = tampered.ciphertext.len() - 1;
        tampered.ciphertext[last] ^= 0x80;
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", 1, &tampered),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn detects_rollback_to_an_older_revision() {
        // 版番号 3 の中身を、サーバが版番号 5 の現行のアイテムとして返した。
        let mut old = sample();
        old.notes = "old".into();
        let old_env = encrypt_item(&vault_key(), "v1", "i1", 3, &old).unwrap();
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", 5, &old_env),
            Err(Error::Decryption)
        );
        // 版番号を 1 つずらしただけでも読めない。
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", 4, &old_env),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", 3, &old_env).unwrap(),
            old
        );
        // 版番号の無い現行の AAD（以前の形式）とも区別する。
        let unversioned = Aad::new("v1", "i1", RecordKind::Item);
        assert_eq!(
            decrypt(&vault_key(), &old_env, &unversioned),
            Err(Error::Decryption)
        );
    }

    #[test]
    fn rejects_unsupported_schema_and_non_json() {
        // 復号で拒む値（0 と未来の版）は、暗号化の時点でも拒む。
        for version in [0, ITEM_SCHEMA_VERSION + 1] {
            let mut item = sample();
            item.schema_version = version;
            assert_eq!(
                encrypt_item(&vault_key(), "v1", "i1", 1, &item).unwrap_err(),
                Error::UnsupportedSchema(version)
            );
            assert_eq!(
                encrypt_item_revision(&vault_key(), "v1", "i1", 1, &item).unwrap_err(),
                Error::UnsupportedSchema(version)
            );
        }

        let env = encrypt(&vault_key(), b"not json hunter2", &Aad::item("v1", "i1", 1)).unwrap();
        let err = decrypt_item(&vault_key(), "v1", "i1", 1, &env).unwrap_err();
        assert_eq!(err, Error::MalformedPayload);
        assert!(!format!("{err} {err:?}").contains("hunter2"));
    }

    #[test]
    fn revision_binds_kind_and_number() {
        let rev = encrypt_item_revision(&vault_key(), "v1", "i1", 7, &sample()).unwrap();
        assert_eq!(
            decrypt_item_revision(&vault_key(), "v1", "i1", 7, &rev).unwrap(),
            sample()
        );
        // 別の版番号・別のアイテムとしては読めない。
        assert_eq!(
            decrypt_item_revision(&vault_key(), "v1", "i1", 8, &rev),
            Err(Error::Decryption)
        );
        assert_eq!(
            decrypt_item_revision(&vault_key(), "v1", "i2", 7, &rev),
            Err(Error::Decryption)
        );
        // 履歴を現行として、現行を履歴として差し替えても検知する。
        assert_eq!(
            decrypt_item(&vault_key(), "v1", "i1", 7, &rev),
            Err(Error::Decryption)
        );
        let current = encrypt_item(&vault_key(), "v1", "i1", 1, &sample()).unwrap();
        assert_eq!(
            decrypt_item_revision(&vault_key(), "v1", "i1", 7, &current),
            Err(Error::Decryption)
        );
        // 版番号の無い履歴の AAD とも区別する。
        let plain_history = Aad::new("v1", "i1", RecordKind::ItemRevision);
        assert_eq!(
            decrypt(&vault_key(), &rev, &plain_history),
            Err(Error::Decryption)
        );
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
