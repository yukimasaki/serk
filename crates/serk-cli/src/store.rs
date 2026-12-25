//! キャッシュの暗号文を名前で引き、復号する。テンプレート配布エンジンの
//! [`SecretResolver`] もここで実装する。
//!
//! - Vault は ID か名前で、アイテムは ID かタイトルで指す。ID が一致すれば復号せずに決まる
//! - 名前で指したときは、その Vault のアイテムを復号してタイトルを照らし合わせる。同じ名前が
//!   2 つ以上あればエラーにする（どれを使うかを推測しない）
//! - 同じ実行の中で復号したアイテムは、メモリに置いて使い回す（エージェントの方式では、同じ
//!   アイテムの承認を何度も求めないため）。プロセスが終わればゼロ化される

use std::cell::RefCell;
use std::collections::HashMap;

use serk_core::{Field, ItemPayload};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::keys::Keys;
use crate::resolver::{ResolveError, SecretResolver};
use crate::state::{Cache, CachedItem, CachedVault, Home, Verified};
use crate::uri::SecretRef;

/// 名前の解決の失敗。
#[derive(Debug, thiserror::Error)]
pub enum LookupError {
    /// `guide` は、名前を確認できていない Vault があるときの、確認のしかた。
    #[error("Vault が見つかりません: {name}{guide}")]
    NoVault { name: String, guide: String },
    #[error("Vault の名前 {name} に当てはまるものが複数あります（{ids}）。ID で指定してください")]
    AmbiguousVault { name: String, ids: String },
    #[error("Vault を指定してください（--vault）。このデバイスには Vault が {0} 個あります")]
    VaultRequired(usize),
    #[error("アイテムが見つかりません: {0}")]
    NoItem(String),
    #[error("アイテムの名前 {name} に当てはまるものが複数あります（{ids}）。ID で指定してください")]
    AmbiguousItem { name: String, ids: String },
}

/// 復号したアイテム。
pub struct Found {
    pub vault: CachedVault,
    pub item: CachedItem,
    pub payload: ItemPayload,
}

/// 一覧や重複確認に必要なメタ情報だけ（フィールドの値や `notes` は持たない）。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct ItemMetadata {
    pub title: String,
    pub kind: String,
    pub tags: Vec<String>,
}

/// キャッシュと鍵。
pub struct Store {
    pub cache: Cache,
    keys: RefCell<Keys>,
    decrypted: RefCell<HashMap<(String, String), ItemPayload>>,
    verified: VerifiedLog,
}

/// 復号できた（AAD の検証を通った）アイテムの版番号。ドロップのときに、確認済みの版番号
/// （`known-revisions.json`）へまとめて書き足す。
#[derive(Default)]
struct VerifiedLog {
    home: Option<Home>,
    entries: RefCell<Vec<Verified>>,
}

impl Drop for VerifiedLog {
    fn drop(&mut self) {
        let Some(home) = &self.home else { return };
        if let Err(e) = home.note_verified(&self.entries.borrow()) {
            eprintln!(
                "警告: 確認済みのバージョン番号を保存できませんでした（{}）",
                e.root_cause()
            );
        }
    }
}

impl Store {
    pub fn new(cache: Cache, keys: Keys) -> Self {
        Self {
            cache,
            keys: RefCell::new(keys),
            decrypted: RefCell::new(HashMap::new()),
            verified: VerifiedLog::default(),
        }
    }

    /// 復号できた版番号を、この状態のフォルダの確認済みの版番号に残す。
    pub fn with_home(mut self, home: Home) -> Self {
        self.verified.home = Some(home);
        self
    }

    pub fn keys(&self) -> std::cell::RefMut<'_, Keys> {
        self.keys.borrow_mut()
    }

    pub fn into_keys(self) -> Keys {
        self.keys.into_inner()
    }

    /// Vault の名前（分からなければ ID）。
    pub fn vault_label(&self, vault: &CachedVault) -> anyhow::Result<String> {
        Ok(self
            .keys()
            .vault_name(vault)?
            .map_or_else(|| vault.id.clone(), |name| crate::state::printable(&name)))
    }

    /// Vault を ID か名前で探す。`None` なら、Vault が 1 つだけのときにそれを使う。
    pub fn vault(&self, name: Option<&str>) -> anyhow::Result<CachedVault> {
        let Some(name) = name else {
            let mut all = self.cache.vaults.values();
            return match (all.next(), all.next()) {
                (Some(v), None) => Ok(v.clone()),
                _ => Err(LookupError::VaultRequired(self.cache.vaults.len()).into()),
            };
        };
        if let Some(v) = self.cache.vaults.get(name) {
            return Ok(v.clone());
        }
        let mut hits = Vec::new();
        let mut unconfirmed = Vec::new();
        for v in self.cache.vaults.values() {
            let known = self.keys().vault_name(v)?;
            if known.as_deref() == Some(name) {
                hits.push(v.clone());
            } else if known.is_none() && self.keys().can_confirm(v) {
                unconfirmed.push(v.id.clone());
            }
        }
        match hits.len() {
            0 => Err(LookupError::NoVault {
                name: name.to_owned(),
                guide: if unconfirmed.is_empty() {
                    String::new()
                } else {
                    format!("。{}", crate::keys::refresh_guide(&unconfirmed))
                },
            }
            .into()),
            1 => Ok(hits.remove(0)),
            _ => Err(LookupError::AmbiguousVault {
                name: name.to_owned(),
                ids: hits
                    .iter()
                    .map(|v| v.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            }
            .into()),
        }
    }

    /// アイテムを復号する（同じ実行の中では使い回す）。
    pub fn decrypt(&self, vault: &CachedVault, item: &CachedItem) -> anyhow::Result<ItemPayload> {
        let key = (vault.id.clone(), item.id.clone());
        if let Some(p) = self.decrypted.borrow().get(&key) {
            if self.cache.item(&vault.id, &item.id).map(|i| i.version) == Some(item.version) {
                return Ok(p.clone());
            }
        }
        let revision = u64::try_from(item.revision).unwrap_or(0);
        let payload =
            self.keys()
                .decrypt_item(vault, &item.id, revision, &item.encrypted_payload)?;
        self.verified.entries.borrow_mut().push(Verified {
            vault_id: vault.id.clone(),
            item_id: item.id.clone(),
            revision: item.revision,
            seq: item.version,
        });
        // 鍵の世代は、ここでは残さない。アイテムを復号できても、エージェントの方式では
        // ラップ済み鍵の AAD を確かめていない（預けた記録の無い鍵もある）。鍵の世代を残すのは、
        // ラップ済み鍵を取り出した経路（`keys::open_vault_key`）だけ（ADR 0013）。
        self.decrypted.borrow_mut().insert(key, payload.clone());
        Ok(payload)
    }

    /// アイテムを復号するが、復号した中身を Store に残さない（まとめて処理するときに、平文を
    /// 全部メモリに置かない）。復号できた版番号は、ドロップのときに確認済みとして残す。
    pub fn decrypt_once(
        &self,
        vault: &CachedVault,
        item: &CachedItem,
    ) -> anyhow::Result<ItemPayload> {
        let revision = u64::try_from(item.revision).unwrap_or(0);
        let payload =
            self.keys()
                .decrypt_item(vault, &item.id, revision, &item.encrypted_payload)?;
        self.verified.entries.borrow_mut().push(Verified {
            vault_id: vault.id.clone(),
            item_id: item.id.clone(),
            revision: item.revision,
            seq: item.version,
        });
        Ok(payload)
    }

    /// Vault のアイテムを ID かタイトルで探して復号する。
    pub fn item(
        &self,
        vault: &CachedVault,
        name: &str,
        include_deleted: bool,
    ) -> anyhow::Result<Found> {
        if let Some(item) = self
            .cache
            .item(&vault.id, name)
            .filter(|i| include_deleted || i.deleted_at.is_none())
        {
            let payload = self.decrypt(vault, item)?;
            return Ok(Found {
                vault: vault.clone(),
                item: item.clone(),
                payload,
            });
        }
        let mut hits = Vec::new();
        for item in self.cache.items_in(&vault.id, include_deleted) {
            let payload = self.decrypt(vault, item)?;
            if payload.title == name {
                hits.push(Found {
                    vault: vault.clone(),
                    item: item.clone(),
                    payload,
                });
            }
        }
        match hits.len() {
            0 => Err(LookupError::NoItem(name.to_owned()).into()),
            1 => Ok(hits.remove(0)),
            _ => Err(LookupError::AmbiguousItem {
                name: name.to_owned(),
                ids: hits
                    .iter()
                    .map(|h| h.item.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            }
            .into()),
        }
    }

    /// Vault の全アイテムを復号する。
    pub fn items(
        &self,
        vault: &CachedVault,
        include_deleted: bool,
    ) -> anyhow::Result<Vec<(CachedItem, ItemPayload)>> {
        self.cache
            .items_in(&vault.id, include_deleted)
            .map(|i| Ok((i.clone(), self.decrypt(vault, i)?)))
            .collect()
    }

    /// 参照の値を返す。Vault・アイテム・フィールドのどれかが無ければ `None`。
    fn lookup(&self, r: &SecretRef) -> anyhow::Result<Option<Zeroizing<String>>> {
        let vault = match self.vault(Some(r.vault())) {
            Ok(v) => v,
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let found = match self.item(&vault, r.item(), false) {
            Ok(f) => f,
            Err(e) if is_not_found(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        Ok(find_field(&found.payload, r.field()).map(|f| Zeroizing::new(f.value.clone())))
    }
}

/// 参照先が無いか。名前を確認できていない Vault があれば、無いとは決めずに、確認のしかたを伝える。
fn is_not_found(e: &anyhow::Error) -> bool {
    match e.downcast_ref::<LookupError>() {
        Some(LookupError::NoVault { guide, .. }) => guide.is_empty(),
        Some(LookupError::NoItem(_)) => true,
        _ => false,
    }
}

/// フィールドを名前で探す。既定のセクション（名前が空）を先に見て、無ければほかのセクションを
/// 前から見る。`<セクション>.<フィールド>` の形でも指せる。
pub fn find_field<'a>(payload: &'a ItemPayload, name: &str) -> Option<&'a Field> {
    if let Some(f) = payload.field("", name) {
        return Some(f);
    }
    if let Some(f) = payload
        .sections
        .iter()
        .flat_map(|s| s.fields.iter())
        .find(|f| f.name == name)
    {
        return Some(f);
    }
    let (section, field) = name.split_once('.')?;
    payload.field(section, field)
}

impl SecretResolver for Store {
    fn resolve(&self, reference: &SecretRef) -> Result<Option<Zeroizing<String>>, ResolveError> {
        // エラーの文は鍵や値を含まない（名前と理由だけ）。
        self.lookup(reference)
            .map_err(|e| ResolveError::new(format!("{reference}: {e:#}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::LocalKeys;
    use serk_core::{FieldType, MasterKey, Section};

    fn setup() -> Store {
        let master = MasterKey::from_bytes([9u8; 32]);
        let mut cache = Cache::default();
        let mut keys = Keys::Local(LocalKeys::new(master.clone()));
        for (vid, vname) in [("v1", "dev"), ("v2", "prod"), ("v3", "dev2")] {
            let vk = serk_core::generate_vault_key().unwrap();
            let meta = serk_core::encrypt_vault_metadata(
                &vk,
                vid,
                &serk_core::VaultMetadata {
                    name: vname.into(),
                    description: String::new(),
                    sensitive: false,
                    extra: Default::default(),
                },
            )
            .unwrap();
            cache.vaults.insert(
                vid.into(),
                CachedVault {
                    id: vid.into(),
                    encrypted_metadata: meta.to_string(),
                    wrapped_key: serk_core::wrap_vault_key(&master, vid, 1, &vk)
                        .unwrap()
                        .to_string(),
                    generation: 1,
                    key_epoch: 1,
                    version: 1,
                    sync_cursor: 1,
                    account_key_id: None,
                    wrapping: Default::default(),
                    account_encryption: None,
                    creator_registry: None,
                },
            );
        }
        let items = [
            ("v1", "a1", "api", None),
            ("v1", "a2", "db", None),
            ("v1", "a3", "old", Some(5)),
            ("v2", "b1", "api", None),
            ("v2", "b2", "api", None),
        ];
        for (vid, iid, title, deleted_at) in items {
            let mut p = ItemPayload::new("secret_bundle", title);
            p.sections.push(Section {
                name: String::new(),
                fields: vec![Field {
                    name: "token".into(),
                    value: format!("{iid}-token"),
                    field_type: FieldType::Hidden,
                    protected: false,
                    extra: Default::default(),
                }],
                extra: Default::default(),
            });
            p.sections.push(Section {
                name: "extra".into(),
                fields: vec![Field {
                    name: "user".into(),
                    value: format!("{iid}-user"),
                    field_type: FieldType::Text,
                    protected: false,
                    extra: Default::default(),
                }],
                extra: Default::default(),
            });
            let v = cache.vaults[vid].clone();
            let env = keys.encrypt_item(&v, iid, 1, &p).unwrap();
            cache.upsert_item(CachedItem {
                id: iid.into(),
                vault_id: vid.into(),
                encrypted_payload: env,
                version: 2,
                revision: 1,
                created_at: 0,
                updated_at: 0,
                deleted_at,
            });
        }
        Store::new(cache, keys)
    }

    fn resolve(store: &Store, r: &str) -> Option<String> {
        store
            .resolve(&r.parse().unwrap())
            .unwrap()
            .map(|v| v.as_str().to_owned())
    }

    #[test]
    fn resolves_by_name_or_id_and_skips_trash() {
        let s = setup();
        assert_eq!(
            resolve(&s, "serk://dev/api/token").as_deref(),
            Some("a1-token")
        );
        assert_eq!(
            resolve(&s, "serk://v1/a2/token").as_deref(),
            Some("a2-token")
        );
        assert_eq!(
            resolve(&s, "serk://dev/db/user").as_deref(),
            Some("a2-user")
        );
        assert_eq!(
            resolve(&s, "serk://dev/db/extra.user").as_deref(),
            Some("a2-user")
        );
        assert_eq!(resolve(&s, "serk://dev/db/missing"), None);
        assert_eq!(resolve(&s, "serk://dev/old/token"), None);
        assert_eq!(resolve(&s, "serk://nope/api/token"), None);
        assert!(s.item(&s.vault(Some("dev")).unwrap(), "old", true).is_ok());
    }

    #[test]
    fn ambiguous_names_are_errors_without_values() {
        let s = setup();
        let err = s
            .resolve(&"serk://prod/api/token".parse().unwrap())
            .unwrap_err();
        let text = err.to_string();
        assert!(text.contains("b1") && text.contains("b2"), "{text}");
        assert!(!text.contains("-token"));
        assert!(matches!(
            s.vault(None).unwrap_err().downcast_ref::<LookupError>(),
            Some(LookupError::VaultRequired(3))
        ));
    }
}
