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
    /// `(vault_id, item_id)` → `(version, ItemMetadata)`。同じ実行内で一覧・重複確認を繰り返すときに使い回す。
    metadata_cache: RefCell<HashMap<(String, String), (i64, ItemMetadata)>>,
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
            metadata_cache: RefCell::new(HashMap::new()),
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
        let items: Vec<CachedItem> = self
            .cache
            .items_in(&vault.id, include_deleted)
            .cloned()
            .collect();
        let found = self.keys().batch_find_by_title(vault, name, &items)?;
        match found {
            crate::agent::BatchFindResult::Found { item_id, plaintext } => {
                let item = items
                    .iter()
                    .find(|i| i.id == item_id)
                    .ok_or_else(|| LookupError::NoItem(name.to_owned()))?;
                let payload = crate::keys::parse_payload(&plaintext)?;
                // CLI が平文を受け取った 1 件だけを確認済みとして残す（AAD 検証を通していない
                // ほかの件の版番号は記録しない）。
                self.verified.entries.borrow_mut().push(Verified {
                    vault_id: vault.id.clone(),
                    item_id: item.id.clone(),
                    revision: item.revision,
                    seq: item.version,
                });
                self.decrypted
                    .borrow_mut()
                    .insert((vault.id.clone(), item.id.clone()), payload.clone());
                Ok(Found {
                    vault: vault.clone(),
                    item: item.clone(),
                    payload,
                })
            }
            crate::agent::BatchFindResult::NotFound => {
                Err(LookupError::NoItem(name.to_owned()).into())
            }
            crate::agent::BatchFindResult::Ambiguous(ids) => Err(LookupError::AmbiguousItem {
                name: name.to_owned(),
                ids: ids.join(", "),
            }
            .into()),
        }
    }

    /// Vault の全アイテムのメタ情報（ID ・タイトル・種別・タグ）を返す。
    /// `VerifiedLog` には記録せず、`decrypted` も埋めない。
    pub fn items(
        &self,
        vault: &CachedVault,
        include_deleted: bool,
    ) -> anyhow::Result<Vec<(CachedItem, ItemMetadata)>> {
        let items: Vec<CachedItem> = self
            .cache
            .items_in(&vault.id, include_deleted)
            .cloned()
            .collect();
        if items.is_empty() {
            return Ok(Vec::new());
        }
        {
            let cache = self.metadata_cache.borrow();
            let cached = items
                .iter()
                .map(|i| {
                    cache
                        .get(&(vault.id.clone(), i.id.clone()))
                        .filter(|(version, _)| *version == i.version)
                        .map(|(_, meta)| meta.clone())
                })
                .collect::<Option<Vec<_>>>();
            if let Some(metas) = cached {
                return Ok(items.into_iter().zip(metas).collect());
            }
        }
        let list = self.keys().batch_list_metadata(vault, &items)?;
        let by_id: HashMap<String, ItemMetadata> = list.into_iter().collect();
        let mut result = Vec::with_capacity(items.len());
        for item in items {
            let meta = by_id.get(&item.id).ok_or_else(|| {
                anyhow::anyhow!("アイテム {} のメタ情報が返されませんでした", item.id)
            })?;
            self.metadata_cache.borrow_mut().insert(
                (vault.id.clone(), item.id.clone()),
                (item.version, meta.clone()),
            );
            result.push((item, meta.clone()));
        }
        Ok(result)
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

    #[test]
    fn batch_find_and_list_work_with_local_keys() {
        let s = setup();
        let v = s.vault(Some("dev")).unwrap();
        let found = s.item(&v, "api", false).unwrap();
        assert_eq!(found.item.id, "a1");
        assert_eq!(found.payload.field("", "token").unwrap().value, "a1-token");
        let all = s.items(&v, false).unwrap();
        let titles: Vec<&str> = all.iter().map(|(_, m)| m.title.as_str()).collect();
        assert_eq!(titles, ["api", "db"]);
        // 一覧では VerifiedLog を増やさない（AAD の検証結果が CLI に返らないため）。
        assert_eq!(s.verified.entries.borrow().len(), 1);
    }

    /// 本物の常駐サービス（[`ServiceAgent`]）に 200 件の高機密 Vault を預け、
    /// 名前検索・一覧・CLI コマンドが N 回の承認にならないことを通しで確かめる。
    #[cfg(target_os = "linux")]
    mod batch_service {
        use serk_core::{Field, FieldType, Section, SymmetricKey};

        use super::*;
        use crate::agent::{AgentError, Caller, Link};
        use crate::items::{self, EditOptions, GetOptions, item_get_to, item_rows};
        use crate::keys::AgentKeys;
        use crate::session;
        use crate::state::{AgentConfig, Mode, StoredVault};
        use crate::testing::service::ServiceAgent;
        use crate::testing::{Fixture, Scripted};

        struct World {
            f: Fixture,
            agent: ServiceAgent,
            vault_id: String,
            vk: SymmetricKey,
            config: AgentConfig,
        }

        fn edit_options() -> EditOptions {
            EditOptions {
                fields: vec![],
                generate: vec![],
                remove: vec![],
                title: None,
                kind: None,
                tags: None,
            }
        }

        impl World {
            fn new() -> Self {
                let mut f = Fixture::new(Mode::Agent);
                let vault_id = f.create_vault("sensitive");
                let agent = ServiceAgent::new(f.dir.path());
                agent.use_service();
                agent
                    .service
                    .install_policy(
                        1,
                        format!(
                            r#"{{"vaults":{{"{vault_id}":{{"require_prompt_every_time":true}}}}}}"#
                        )
                        .as_bytes(),
                    )
                    .unwrap();
                let vault = f.home.load_cache().unwrap().vaults[&vault_id].clone();
                let vk = crate::keys::unwrap_vault_key_unchecked(&f.master, &vault).unwrap();
                let owner = f.account.server_account().unwrap();
                let key_id = crate::keys::vault_key_id(&owner, &f.account.tag, &vault);
                let mut link = Link::service(agent.script.clone(), None, Caller::default());
                link.unlock().unwrap();
                link.store_key(&key_id, &vault_id, &vk, true).unwrap();
                agent.take_approvals();

                let mut config = AgentConfig {
                    bridge: agent.script.clone(),
                    sealed_by_service: true,
                    ..AgentConfig::default()
                };
                config.stored.insert(
                    vault_id.clone(),
                    StoredVault {
                        generation: vault.generation,
                        key_epoch: vault.key_epoch,
                        version: vault.version,
                        metadata: None,
                        metadata_unverified: false,
                        web_deposited: false,
                        public_wrap: None,
                        creator_checkpoint: None,
                        scope: Some(owner.slot().to_owned()),
                        in_scope: true,
                    },
                );
                let mut account = f.home.account().unwrap();
                account.agent = Some(config.clone());
                f.home.save_account(&account).unwrap();
                f.reload();
                Self {
                    f,
                    agent,
                    vault_id,
                    vk,
                    config,
                }
            }

            fn store(&self) -> Store {
                let account = self.f.home.account().unwrap();
                let link = Link::service(self.agent.script.clone(), None, Caller::default());
                let keys = Keys::Agent(Box::new(AgentKeys::new(
                    link,
                    account.tag.clone(),
                    account.server_account(),
                    &self.config,
                )));
                Store::new(self.f.home.load_cache().unwrap(), keys).with_home(self.f.home.clone())
            }

            fn add_items(&self, count: usize) {
                self.add_items_with_note(count, 0);
            }

            fn add_items_with_note(&self, count: usize, note_len: usize) {
                let cache = self.f.home.load_cache().unwrap();
                let vault = &cache.vaults[&self.vault_id];
                for i in 0..count {
                    let title = if i == 137 {
                        "target".to_owned()
                    } else {
                        format!("item-{i:03}")
                    };
                    let mut payload = ItemPayload::new("secret_bundle", &title);
                    payload.tags.push("tag".into());
                    if note_len > 0 {
                        payload.notes = "n".repeat(note_len);
                    }
                    payload.sections.push(Section {
                        name: String::new(),
                        fields: vec![Field {
                            name: "token".into(),
                            value: format!("{title}-token"),
                            field_type: FieldType::Hidden,
                            protected: false,
                            extra: Default::default(),
                        }],
                        extra: Default::default(),
                    });
                    let id = format!("i{i:03}");
                    let env = serk_core::encrypt_item(&self.vk, &self.vault_id, &id, 1, &payload)
                        .unwrap();
                    session::with_api(&self.f.home, &self.f.account, |api| {
                        api.create_item(
                            &self.vault_id,
                            &id,
                            &env.to_string(),
                            vault.generation,
                            vault.key_epoch,
                        )
                    })
                    .unwrap();
                }
                session::sync_now(&self.f.home, &self.f.account).unwrap();
            }

            fn ctx(&self) -> crate::session::Ctx {
                self.f.ctx(Scripted::new(&[]))
            }

            fn new_log(&self, before: usize) -> Vec<String> {
                self.agent.log()[before..].to_vec()
            }
        }

        #[test]
        fn one_approval_for_200_items_find_and_list_with_verified_log() {
            let w = World::new();
            w.add_items(200);
            let store = w.store();
            let v = store.vault(Some(&w.vault_id)).unwrap();

            let before = w.agent.log().len();
            let found = store.item(&v, "target", false).unwrap();
            assert_eq!(found.item.id, "i137");
            assert_eq!(
                found.payload.field("", "token").unwrap().value,
                "target-token"
            );
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            let log = w.new_log(before);
            assert!(log.iter().any(|l| l.starts_with("svc batch_begin")));
            assert!(log.iter().any(|l| l.starts_with("svc batch_approve")));
            assert!(log.iter().any(|l| l.starts_with("svc batch_chunks")));
            assert!(!log.iter().any(|l| l.starts_with("svc decrypt")));
            assert!(!log.iter().any(|l| l.starts_with("svc encrypt")));
            drop(store);
            // 一致した 1 件だけが確認済み版番号に残る（照合に使われた 199 件は残らない）。
            let known = w.f.home.load_known().unwrap();
            let items = &known.items[&w.vault_id];
            assert_eq!(items.len(), 1);
            assert!(items.contains_key("i137"));

            let store = w.store();
            let before = w.agent.log().len();
            let rows = store.items(&v, false).unwrap();
            assert_eq!(rows.len(), 200);
            assert_eq!(rows[137].1.title, "target");
            assert_eq!(rows[137].1.tags, ["tag"]);
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            // 同じ実行内で再び一覧を取っても承認は増えない（metadata_cache）。
            assert_eq!(store.items(&v, false).unwrap().len(), 200);
            assert!(w.agent.take_approvals().is_empty());
            assert_eq!(
                w.new_log(before)
                    .iter()
                    .filter(|l| l.starts_with("svc batch_begin"))
                    .count(),
                1
            );
            drop(store);
            // 一覧は VerifiedLog に書かない。
            assert_eq!(w.f.home.load_known().unwrap().items[&w.vault_id].len(), 1);
        }

        #[test]
        fn duplicate_titles_never_return_values() {
            let w = World::new();
            w.add_items(2);
            let mut payload = ItemPayload::new("secret_bundle", "item-000");
            payload.tags.push("dup-tag".into());
            let env = serk_core::encrypt_item(&w.vk, &w.vault_id, "dup", 1, &payload).unwrap();
            session::with_api(&w.f.home, &w.f.account, |api| {
                api.create_item(&w.vault_id, "dup", &env.to_string(), 1, 1)
            })
            .unwrap();
            session::sync_now(&w.f.home, &w.f.account).unwrap();
            let store = w.store();
            let v = store.vault(Some(&w.vault_id)).unwrap();
            let e = store.item(&v, "item-000", false).err().unwrap();
            let msg = format!("{e:#}");
            assert!(msg.contains("i000") && msg.contains("dup"), "{msg}");
            assert!(!msg.contains("item-000-token"), "{msg}");
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
        }

        #[test]
        fn old_agent_gets_unsupported_guidance() {
            let w = World::new();
            w.add_items(2);
            w.agent.hide_capability("batch_query");
            let store = w.store();
            let v = store.vault(Some(&w.vault_id)).unwrap();
            let e = store.item(&v, "item-000", false).err().unwrap();
            let text = format!("{e:#}");
            assert!(
                text.contains("まとめての検索と一覧") && text.contains("serk-win-agent.exe"),
                "{text}"
            );
            assert!(e.downcast_ref::<AgentError>().is_some());
            assert!(!w.agent.log().iter().any(|l| l.contains("batch_begin")));
        }

        #[test]
        fn cli_commands_use_one_batch_approval_for_reads_and_lists() {
            let w = World::new();
            w.add_items(200);
            let ctx = w.ctx();

            let before = w.agent.log().len();
            let mut out = Vec::new();
            item_get_to(
                &mut out,
                &ctx,
                Some(&w.vault_id),
                "target",
                &GetOptions {
                    field: Some("token".into()),
                    reveal: false,
                    field_names: false,
                    include_deleted: false,
                    otp: false,
                },
            )
            .unwrap();
            assert_eq!(String::from_utf8(out).unwrap().trim(), "target-token");
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            assert!(
                !w.new_log(before)
                    .iter()
                    .any(|l| l.starts_with("svc decrypt"))
            );

            let before = w.agent.log().len();
            let (_, store) = items::open_store(&ctx).unwrap();
            let got = store
                .resolve(
                    &format!("serk://{}/target/token", w.vault_id)
                        .parse()
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(got.as_deref().map(String::as_str), Some("target-token"));
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            assert!(
                !w.new_log(before)
                    .iter()
                    .any(|l| l.starts_with("svc decrypt"))
            );

            let before = w.agent.log().len();
            assert_eq!(
                item_rows(&ctx, Some(&w.vault_id), false).unwrap().len(),
                200
            );
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            assert!(
                !w.new_log(before)
                    .iter()
                    .any(|l| l.starts_with("svc decrypt"))
            );

            // 作成時の重複確認も 1 回のバッチ（＋書き込みの承認 1 回）。
            let before = w.agent.log().len();
            items::item_create(&ctx, Some(&w.vault_id), "fresh", &edit_options()).unwrap();
            let approvals = w.agent.take_approvals();
            assert_eq!(
                approvals.iter().filter(|a| *a == "batch_approve").count(),
                1
            );
            assert_eq!(approvals.iter().filter(|a| *a == "encrypt").count(), 1);
            assert!(
                !w.new_log(before)
                    .iter()
                    .any(|l| l.starts_with("svc decrypt"))
            );

            // 改名時の元の検索と重複確認も、各 1 回のバッチで済む（＋書き込みの承認 1 回）。
            let before = w.agent.log().len();
            items::item_edit(
                &ctx,
                Some(&w.vault_id),
                "target",
                &EditOptions {
                    title: Some("renamed".into()),
                    ..edit_options()
                },
            )
            .unwrap();
            let approvals = w.agent.take_approvals();
            assert_eq!(
                approvals.iter().filter(|a| *a == "batch_approve").count(),
                2
            );
            // 現行アイテムと履歴の 2 回の書き込み。
            assert_eq!(approvals.iter().filter(|a| *a == "encrypt").count(), 2);
            assert!(
                !w.new_log(before)
                    .iter()
                    .any(|l| l.starts_with("svc decrypt"))
            );
        }

        #[test]
        fn large_vault_find_and_list_use_multiple_chunks_and_pages_with_one_approval() {
            let w = World::new();
            w.add_items_with_note(600, 4000);
            let total: usize =
                w.f.home
                    .load_cache()
                    .unwrap()
                    .items
                    .values()
                    .flat_map(|vault_items| vault_items.values())
                    .map(|i| i.encrypted_payload.len())
                    .sum();
            assert!(total > 2 * 1024 * 1024, "{total}");
            let store = w.store();
            let v = store.vault(Some(&w.vault_id)).unwrap();

            let before = w.agent.log().len();
            let found = store.item(&v, "target", false).unwrap();
            assert_eq!(found.item.id, "i137");
            assert_eq!(
                found.payload.field("", "token").unwrap().value,
                "target-token"
            );
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            let log = w.new_log(before);
            assert!(
                log.iter()
                    .filter(|l| l.starts_with("svc batch_manifest"))
                    .count()
                    >= 2,
                "{log:?}"
            );
            assert!(
                log.iter()
                    .filter(|l| l.starts_with("svc batch_chunks"))
                    .count()
                    >= 2,
                "{log:?}"
            );

            let before = w.agent.log().len();
            let rows = store.items(&v, false).unwrap();
            assert_eq!(rows.len(), 600);
            assert_eq!(rows[137].1.title, "target");
            assert_eq!(w.agent.take_approvals(), ["batch_approve"]);
            let log = w.new_log(before);
            assert!(
                log.iter()
                    .filter(|l| l.starts_with("svc batch_result"))
                    .count()
                    >= 2,
                "{log:?}"
            );
        }
    }
}
