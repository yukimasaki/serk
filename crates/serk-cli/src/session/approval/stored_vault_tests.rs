//! エージェントに預けた Vault の鍵と、端末の控え（#359）の通しのテスト。
//!
//! サーバと常駐サービスは、どちらも本物の要求の処理を動かす（[`ServiceAgent`]）。鍵の ID は、
//! `:v:`（パスワードで預けた）・`:w:`（WebUI から預けた）・`:c:`（Windows Hello で作った）の 3 種類。

use std::rc::Rc;
use std::time::Duration;

use serk_core::creator::{CreatorRegistry, CreatorRegistryPin, CreatorSigner};
use serk_core::local_transfer::{PairingKey, Scope, Subject};
use serk_core::vault_creation::{CreatorSetup, VaultRecipient};
use serk_core::{SymmetricKey, VaultMetadata};
use serk_server::config::{Argon2Cost, Settings};

use super::{Client, login_to_agent};
use crate::items::{self, EditOptions};
use crate::masterkdf::Masters;
use crate::session::{self, Ctx, PAUSE, PolicySource};
use crate::state::{AgentConfig, CachedVault, Home, Mode};
use crate::testing::service::{SERVICE_ID, ServiceAgent};
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted, V2Keys};

const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};

/// サーバ、Windows（サービスと user モードのエージェント）、解錠済みの WebUI。
struct World {
    /// `f.home` は WebUI の役（制限の無いセッションと、Account Key を持つ）。
    f: Fixture,
    keys: V2Keys,
    masters: Masters,
    agent: ServiceAgent,
    account_id: String,
    pin: CreatorRegistryPin,
}

/// `serk` を使う 1 つの端末。
struct Device<'a> {
    world: &'a World,
    home: Home,
}

impl World {
    fn new() -> Self {
        let mut f = Fixture::new(Mode::Agent);
        let mut settings = Settings::for_tests();
        settings.kdf_target = Some(TARGET);
        settings.key_hierarchy_v2 = true;
        settings.public_vault_wrap = true;
        f.server.restart_with_local_webauthn(settings);
        f.account.server.clone_from(&f.server.url);
        f.home.save_account(&f.account).unwrap();
        let keys = f.switch_to_v2(TARGET);
        crate::account::track_account_id(&f.home, true).unwrap();
        session::fetch_and_reconcile(&f.home, None).unwrap();
        session::sync_now(&f.home, &f.home.account().unwrap()).unwrap();
        f.reload();

        let kdf = f.account.kdf_params().unwrap();
        let first = session::first_stage(&kdf, PASSWORD, &f.sk).unwrap();
        let masters = Masters::derive(&first, &f.account).unwrap();
        session::prepare_account_encryption_key(&f.home, &first, &masters).unwrap();
        f.reload();

        let agent = ServiceAgent::new(f.dir.path());
        agent.use_service();
        let account_id = f.account.account_id.clone().unwrap();
        let (signer_id, public_key) = agent.disk.new_creator(&account_id);
        let mut registry = CreatorRegistry {
            account_id: account_id.clone(),
            account_key_id: keys.account_key_id.clone(),
            version: 1,
            signers: vec![CreatorSigner {
                signer_id,
                service_id: SERVICE_ID.into(),
                public_key,
                revoked: false,
            }],
            mac: String::new(),
        };
        let pin = registry.authenticate(&keys.account_key).unwrap();
        let auth = session::auth_key_b64(&first).unwrap();
        session::with_api(&f.home, &f.account, |api| {
            api.put_creator_registry(&registry, &auth, &[])
        })
        .unwrap();
        f.home.save_creator_pin(&pin, true).unwrap();
        Self {
            f,
            keys,
            masters,
            agent,
            account_id,
            pin,
        }
    }

    fn origin(&self) -> String {
        self.f.server.url.clone()
    }

    fn vault(&self, id: &str) -> CachedVault {
        self.f.server_state().vaults[id].clone()
    }

    fn vault_key(&self, vault: &CachedVault) -> SymmetricKey {
        crate::keys::open_vault_key_any(Some(&self.f.home), &self.masters, vault).unwrap()
    }

    fn metadata(&self, id: &str) -> VaultMetadata {
        let vault = self.vault(id);
        crate::keys::decrypt_vault_meta(&self.vault_key(&vault), &vault).unwrap()
    }

    /// WebUI で Vault を作る（対称ラップ）。
    fn create_vault(&self, name: &str) -> String {
        let id = items::new_id().unwrap();
        let key = serk_core::generate_vault_key().unwrap();
        let wrapped =
            serk_core::wrap_vault_key_with_account_key(&self.keys.account_key, &id, 1, &key)
                .unwrap();
        let metadata = VaultMetadata {
            name: name.into(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        };
        let envelope = serk_core::encrypt_vault_metadata(&key, &id, &metadata).unwrap();
        let binding = crate::api::WrapBinding::Account {
            account_key_id: self.keys.account_key_id.clone(),
        };
        session::with_api(&self.f.home, &self.f.account, |api| {
            api.create_vault(&id, &envelope.to_string(), &wrapped.to_string(), &binding)
        })
        .unwrap();
        id
    }

    /// WebUI で名前と高機密の印を変える。
    fn edit_in_webui(&self, id: &str, name: Option<&str>, sensitive: Option<bool>) {
        let vault = self.vault(id);
        let key = self.vault_key(&vault);
        let mut metadata = crate::keys::decrypt_vault_meta(&key, &vault).unwrap();
        if let Some(name) = name {
            name.clone_into(&mut metadata.name);
        }
        if let Some(sensitive) = sensitive {
            metadata.sensitive = sensitive;
        }
        let envelope = serk_core::encrypt_vault_metadata(&key, id, &metadata).unwrap();
        self.put_metadata(&vault, &envelope.to_string());
    }

    fn put_metadata(&self, vault: &CachedVault, envelope: &str) {
        session::with_api(&self.f.home, &self.f.account, |api| {
            api.update_vault(&vault.id, vault.version, envelope, vault.key_epoch)
        })
        .unwrap();
    }

    fn device(&self, name: &str) -> Device<'_> {
        let home = Home::new(self.f.dir.path().join(name));
        home.ensure_dir().unwrap();
        Device { world: self, home }
    }

    /// パスワードを一度も使っていない端末（`serk login --approval`。端末鍵なし）。
    fn approval_device(&self, name: &str) -> Device<'_> {
        self.f.server.exec(
            "INSERT OR IGNORE INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
             SELECT id, x'01', '{}', 'test', 0 FROM users",
            &[],
        );
        let db = self.f.server.db();
        PAUSE.with(|pause| {
            *pause.borrow_mut() = Box::new(move |_| {
                db.exec(
                    "UPDATE cli_approval_requests
                     SET user_id = (SELECT id FROM users), credential_id = (SELECT id FROM webauthn_credentials),
                         auth_epoch = (SELECT auth_epoch FROM users), last_poll_at = NULL",
                );
            });
        });
        let device = self.device(name);
        let (ctx, _) = device.ctx(&[]);
        // 初めてのログインでは、エージェントの設定は接続先だけ。
        let (config, _) = super::prepare_agent(&ctx, Mode::Agent, None)
            .unwrap()
            .unwrap();
        assert!(config.stored.is_empty() && !config.sealed_by_service && !config.user_mode_keys);
        login_to_agent(&ctx, &Client::new(&self.f.server.url), EMAIL, name, config).unwrap();
        PAUSE.with(|pause| *pause.borrow_mut() = Box::new(|_| {}));
        device.prepare();
        device
    }

    /// パスワードで解錠して、今ある Vault の鍵を預けた端末（端末鍵あり）。
    ///
    /// パスキーの承認を挟まないように、[`Self::approval_device`] より先に作る。
    fn password_device(&self, name: &str) -> Device<'_> {
        let device = self.device(name);
        let client = Client::new(&self.f.server.url);
        let kdf = self.f.account.kdf_params().unwrap();
        let first = session::first_stage(&kdf, PASSWORD, &self.f.sk).unwrap();
        let auth = session::auth_key_b64(&first).unwrap();
        let crate::api::LoginOutcome::Signed(session) = client.login(EMAIL, &auth, name).unwrap()
        else {
            panic!("パスキーの承認を求められた");
        };
        let mut account = self.f.account.clone();
        account.tag = crate::state::Account::tag_for(&account.server, EMAIL, device.home.dir());
        let service = crate::agent::test_mode::get() != crate::agent::AgentMode::User;
        account.agent = Some(AgentConfig {
            bridge: self.agent.script.clone(),
            user_mode_keys: !service,
            ..AgentConfig::default()
        });
        device.home.save_account(&account).unwrap();
        device.home.save_session(&session).unwrap();
        device
            .home
            .save_cache(&crate::state::Cache::default())
            .unwrap();
        device.prepare();
        device.unlock_with_password().unwrap();
        device
    }
}

impl Device<'_> {
    /// 5〜6 のセットアップ（確認値、Vault 作成用の公開鍵、WebUI とのペアリング）を済ませる。
    fn prepare(&self) {
        let world = self.world;
        self.home.save_creator_pin(&world.pin, true).unwrap();
        let (state, capabilities) = session::with_api(&world.f.home, &world.f.account, |api| {
            Ok((
                api.account_encryption()?,
                api.vault_creation_capabilities()?,
            ))
        })
        .unwrap();
        let recipient = state.key.unwrap();
        let account = self.home.account().unwrap();
        world.agent.disk.state().creator_setups.push(CreatorSetup {
            scope: Scope {
                origin: world.origin(),
                account_id: world.account_id.clone(),
                account_key_id: world.keys.account_key_id.clone(),
                subject: Subject::CreatorCheckpoint,
            },
            account_tag: account.tag,
            recipient: VaultRecipient {
                key_id: recipient.key_id,
                generation: recipient.generation,
                public_key: recipient.public_key,
            },
            checkpoint: world.pin.clone(),
            signer_id: world.agent_signer(),
            receipt_public_key: capabilities.receipt_public_key,
        });
    }

    fn ctx(&self, answers: &[&str]) -> (Ctx, Rc<Scripted>) {
        let prompts = Scripted::new(answers);
        let mut ctx = self.world.f.ctx(prompts.clone());
        ctx.home = self.home.clone();
        (ctx, prompts)
    }

    /// パスワードも Secret Key も聞かれずに `run` を終える。
    fn without_password(&self, run: impl FnOnce(&Ctx) -> anyhow::Result<()>) -> anyhow::Result<()> {
        let (ctx, prompts) = self.ctx(&[]);
        let result = run(&ctx);
        assert!(prompts.asked.borrow().is_empty(), "{result:?}");
        result
    }

    fn unlock(&self) -> anyhow::Result<()> {
        self.without_password(|ctx| session::unlock(ctx, 60, false))
    }

    fn unlock_with_password(&self) -> anyhow::Result<()> {
        let sk = self.world.f.sk_text();
        session::unlock(&self.ctx(&[PASSWORD, &sk]).0, 60, true)
    }

    fn create_vault(&self, name: &str) -> anyhow::Result<String> {
        self.without_password(|ctx| items::vault_create_with_approval(ctx, name, "", false, true))?;
        let cache = self.home.load_cache()?;
        let mut created = cache.vaults.values().filter(|vault| {
            !vault.wrapping.is_symmetric() && self.world.metadata(&vault.id).name == name
        });
        Ok(created.next().unwrap().id.clone())
    }

    fn edit(&self, id: &str, name: Option<&str>, sensitive: Option<bool>) -> anyhow::Result<()> {
        self.without_password(|ctx| items::vault_edit(ctx, id, name, sensitive))
    }

    fn write(&self, id: &str, title: &str) -> anyhow::Result<()> {
        let options = EditOptions {
            fields: vec![],
            generate: vec![],
            remove: vec![],
            title: None,
            kind: None,
            tags: Some(vec![format!("{title}-tag")]),
        };
        self.without_password(|ctx| items::item_create(ctx, Some(id), title, &options))
    }

    fn assert_readable(&self, id: &str, title: &str) {
        self.read(id, title).unwrap();
    }

    fn read(&self, id: &str, title: &str) -> anyhow::Result<()> {
        self.without_password(|ctx| {
            let (_, store) = items::open_store(ctx)?;
            let vault = store.vault(Some(id))?;
            let item = store.item(&vault, title, false)?;
            assert_eq!(item.payload.tags, [format!("{title}-tag")]);
            Ok(())
        })
    }

    /// 控えから読む名前と印が、サーバの今の値と同じ。
    fn assert_remembered(&self, id: &str, name: &str, sensitive: bool) {
        let metadata = self.world.metadata(id);
        assert_eq!((&*metadata.name, metadata.sensitive), (name, sensitive));
        assert_eq!(
            self.names(id).unwrap(),
            (Some(name.to_owned()), Some(sensitive))
        );
    }

    fn names(&self, id: &str) -> anyhow::Result<(Option<String>, Option<bool>)> {
        let (ctx, _) = self.ctx(&[]);
        let account = self.home.account()?;
        let (cache, _) = session::sync_now(&self.home, &account)?;
        let mut keys = session::open_keys(&ctx, &account)?;
        let vault = &cache.vaults[id];
        Ok((keys.vault_name(vault)?, keys.vault_sensitive(vault)?))
    }

    fn agent_config(&self) -> AgentConfig {
        self.home.account().unwrap().agent.unwrap()
    }

    fn change_config(&self, change: impl FnOnce(&mut AgentConfig)) {
        self.home
            .update_account(|account| {
                change(account.agent.as_mut().unwrap());
                Ok(())
            })
            .unwrap();
    }

    /// `serk agent deposit-vault`。WebUI の役が、要求を確かめて鍵を返す。
    fn deposit(&self, id: &str) -> anyhow::Result<()> {
        let world = self.world;
        let account = self.home.account().unwrap();
        let pairing = PairingKey::generate().unwrap();
        session::link_for(&self.ctx(&[]).0, &account)
            .and_then(|mut link| {
                link.unlock()?;
                Ok(link.local_pair(
                    &world.origin(),
                    &world.account_id,
                    &account.tag,
                    &pairing,
                    true,
                )?)
            })
            .unwrap();
        let vault = world.vault(id);
        let key = world.vault_key(&vault);
        let expected = Scope {
            origin: world.origin(),
            account_id: world.account_id.clone(),
            account_key_id: world.keys.account_key_id.clone(),
            subject: Subject::VaultKey {
                vault_id: id.to_owned(),
                generation: vault.generation as u64,
                key_epoch: vault.key_epoch as u64,
            },
        };
        let session = world.f.home.load_session().unwrap().unwrap();
        let bearer = format!("Bearer {}", session.access_token.as_str());
        let relay = format!("{}/api/v1/local-transfer", world.origin());
        let offers = world.agent.offers();
        offers.lock().unwrap().take();
        let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop = done.clone();
        let webui = std::thread::spawn(move || {
            let http = ureq::Agent::config_builder()
                .http_status_as_error(false)
                .build()
                .new_agent();
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
                let Some(offer) = offers.lock().unwrap().clone() else {
                    continue;
                };
                let url = format!("{relay}/{}", offer.request.request_id);
                let relayed = http.get(&url).header("authorization", &bearer).call();
                if relayed.unwrap().status() != 200 {
                    continue;
                }
                let now = crate::api::now_ms() as u64;
                let reply = offer
                    .respond(&pairing, &expected, now, key.as_bytes())
                    .unwrap();
                let sent = http
                    .post(format!("{url}/reply"))
                    .header("authorization", &bearer)
                    .content_type("application/json")
                    .send(&serde_json::to_vec(&reply).unwrap()[..])
                    .unwrap();
                assert_eq!(sent.status(), 204);
                return;
            }
        });
        let result = self.without_password(|ctx| crate::local_transfer::deposit_vault(ctx, id));
        done.store(true, std::sync::atomic::Ordering::Relaxed);
        webui.join().unwrap();
        result
    }

    /// WebUI で作った Vault を預け、サービスに預けた印を付けた端末にする。
    fn deposit_new_vault(&self, name: &str) -> String {
        let id = self.world.create_vault(name);
        self.deposit(&id).unwrap();
        id
    }
}

impl World {
    fn agent_signer(&self) -> String {
        let registry =
            session::with_api(&self.f.home, &self.f.account, |api| api.creator_registry());
        registry.unwrap().unwrap().signers[0].signer_id.clone()
    }
}

// ---------------------------------------------------------------------------
// 1. 鍵を 1 つも預けていない端末で、最初の Vault を Windows Hello で作る
// ---------------------------------------------------------------------------

#[test]
fn first_created_vault_can_be_unlocked() {
    let world = World::new();
    let device = world.approval_device("new");
    device.create_vault("first").unwrap();
    world.agent.lock();
    device.unlock().unwrap();
    assert!(device.agent_config().sealed_by_service);
}

#[test]
fn first_created_vault_can_be_written() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("first").unwrap();
    device.write(&id, "api").unwrap();
    device.assert_readable(&id, "api");
}

#[test]
fn second_vault_can_be_created_after_the_first() {
    let world = World::new();
    let device = world.approval_device("new");
    device.create_vault("first").unwrap();
    device.create_vault("second").unwrap();
}

#[test]
fn webui_vault_can_be_deposited_after_the_first_creation() {
    let world = World::new();
    let device = world.approval_device("new");
    let first = device.create_vault("first").unwrap();
    let web = device.deposit_new_vault("web");
    device.write(&web, "api").unwrap();
    device.write(&first, "api").unwrap();
}

/// 前の版の CLI が残した状態（控えが 1 件あり、`sealed_by_service` が偽）からも、パスワードなしで戻る。
#[test]
fn device_stopped_after_the_first_creation_recovers_without_a_password() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("first").unwrap();
    device.change_config(|config| config.sealed_by_service = false);
    world.agent.lock();
    device.unlock().unwrap();
    device.write(&id, "api").unwrap();
    assert!(device.agent_config().sealed_by_service);
}

/// user モードに預けた鍵の控えが残る端末を、サービスに預けた端末とみなさない（#316）。
#[test]
fn user_mode_keys_are_not_taken_for_service_keys() {
    let world = World::new();
    let id = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    assert!(!world.agent.user_disk.key_ids().is_empty());
    device
        .home
        .update_account(|account| {
            account.approval_login = true;
            Ok(())
        })
        .unwrap();
    // サービスを入れたが、`serk agent migrate` はまだ。
    world.agent.use_service();
    device.unlock().unwrap_err();
    device.write(&id, "api").unwrap_err();
    let config = device.agent_config();
    assert!(!config.sealed_by_service && config.user_mode_keys);
    assert!(world.agent.disk.key_ids().is_empty());
}

// ---------------------------------------------------------------------------
// 2. WebUI から預けた Vault（`:w:`）の `serk vault edit`
// ---------------------------------------------------------------------------

/// 編集 → 読む → 書く → もう一度編集、まで通る。
#[test]
fn webui_deposited_vault_can_be_edited_and_used_again() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.write(&id, "before").unwrap();

    device.edit(&id, Some("renamed"), Some(true)).unwrap();
    device.assert_remembered(&id, "renamed", true);
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();
    device.edit(&id, None, Some(false)).unwrap();
    device.assert_remembered(&id, "renamed", false);
}

/// `:v:` と `:w:` の両方がある端末で編集しても、WebUI から預けた印を消さない。
#[test]
fn editing_keeps_the_webui_deposit_when_both_keys_exist() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("both");
    device.deposit(&id).unwrap();
    assert!(device.agent_config().stored[&id].web_deposited);

    device.edit(&id, Some("renamed"), None).unwrap();
    device.assert_remembered(&id, "renamed", false);
    device.write(&id, "api").unwrap();
    assert!(device.agent_config().stored[&id].web_deposited);
}

// ---------------------------------------------------------------------------
// 3. Windows Hello で作った Vault（`:c:`）の `serk vault edit`（端末鍵なし）
// ---------------------------------------------------------------------------

fn edit_created_vault(name: Option<&str>, sensitive: Option<bool>) {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();

    device.edit(&id, name, sensitive).unwrap();
    device.assert_remembered(&id, name.unwrap_or("made"), sensitive.unwrap_or(false));
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();
}

#[test]
fn created_vault_can_be_renamed_without_a_device_key() {
    edit_created_vault(Some("renamed"), None);
}

#[test]
fn created_vault_can_be_marked_without_a_device_key() {
    edit_created_vault(None, Some(true));
}

/// 印を外す編集。付けるのは WebUI で行う。
#[test]
fn created_vault_can_be_unmarked_without_a_device_key() {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    world.edit_in_webui(&id, None, Some(true));
    device.edit(&id, None, Some(false)).unwrap();
    device.assert_remembered(&id, "made", false);
    device.write(&id, "after").unwrap();
}

/// 端末鍵があっても、`:c:` の Vault の編集は控えの保存まで進む。
#[test]
fn created_vault_can_be_renamed_with_a_device_key() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let id = device.create_vault("made").unwrap();
    device.edit(&id, Some("renamed"), None).unwrap();
    device.assert_remembered(&id, "renamed", false);
    device.write(&id, "after").unwrap();
}

/// サーバの更新のあとに止まった編集は、同じコマンドのやり直しで控えが進む。
#[test]
fn stopped_edit_is_finished_by_the_same_command() {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    // サーバだけが新しくなった状態にする。
    world.edit_in_webui(&id, Some("renamed"), None);
    let version = world.vault(&id).version;

    device.edit(&id, Some("renamed"), None).unwrap();
    assert_eq!(world.vault(&id).version, version);
    device.assert_remembered(&id, "renamed", false);
    device.write(&id, "after").unwrap();
}

// ---------------------------------------------------------------------------
// 4. ほかのクライアントが名前か印を変えたあとの書き込み
// ---------------------------------------------------------------------------

/// WebUI で変えたあと、書き込めて、新しい名前と印を読める。
fn write_after_webui_edit(device: &Device<'_>, id: &str) {
    device.write(id, "before").unwrap();
    device.world.edit_in_webui(id, Some("renamed"), None);
    device.write(id, "after-name").unwrap();
    device.assert_remembered(id, "renamed", false);
    device.world.edit_in_webui(id, None, Some(true));
    device.write(id, "after-mark").unwrap();
    device.assert_remembered(id, "renamed", true);
    device.assert_readable(id, "before");
}

#[test]
fn created_vault_is_writable_after_a_webui_edit_without_a_device_key() {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    write_after_webui_edit(&device, &id);
}

#[test]
fn created_vault_is_writable_after_a_webui_edit_with_a_device_key() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let id = device.create_vault("made").unwrap();
    write_after_webui_edit(&device, &id);
}

#[test]
fn password_deposited_vault_is_writable_after_a_webui_edit() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("password");
    write_after_webui_edit(&device, &id);
}

#[test]
fn webui_deposited_vault_is_writable_after_a_webui_edit() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    world.edit_in_webui(&id, Some("renamed"), Some(true));
    device.write(&id, "api").unwrap();
    device.assert_readable(&id, "api");
}

/// 復号できない名前を返されたら、書き込まず、控えも進めない。
#[test]
fn unverified_metadata_does_not_advance_the_stored_record() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    let before = device.agent_config().stored[&id].clone();
    // 別の Vault の名前の暗号文に差し替える。
    let other = world.vault(&web).encrypted_metadata;
    world.put_metadata(&world.vault(&id), &other);
    device.write(&id, "api").unwrap_err();
    assert_eq!(device.agent_config().stored[&id], before);
}

/// サーバが前の版の名前を返しても、控えを前の版に戻さない。
#[test]
fn older_metadata_does_not_roll_the_stored_record_back() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("password");
    let old = world.vault(&id);
    device.edit(&id, Some("renamed"), None).unwrap();
    let before = device.agent_config().stored[&id].clone();
    world.f.server.exec(
        &format!(
            "UPDATE vaults SET encrypted_metadata = ?, version = {} WHERE id = ?",
            old.version
        ),
        &[&old.encrypted_metadata, &id],
    );
    // 差分の同期が、前の版の行をもう一度返すようにする。
    world.f.server.exec(
        "UPDATE vaults SET sync_cursor = (SELECT sync_seq + 1 FROM users)",
        &[],
    );
    world
        .f
        .server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    let _ = device.write(&id, "api");
    let _ = device.edit(&id, Some("dev"), None);
    assert_eq!(device.agent_config().stored[&id], before);
}

// ---------------------------------------------------------------------------
// 5. 公開鍵ラップの Vault があるときの、パスワードでの預け直し
// ---------------------------------------------------------------------------

#[test]
fn password_rekey_works_with_a_created_vault() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.unlock_with_password().unwrap();
    // サービスが必ず断る `:c:` の鍵は、送らずに飛ばす。
    assert!(
        !world
            .agent
            .log()
            .iter()
            .any(|request| { request.starts_with("svc store_key") && request.contains(":c:") })
    );
    device.write(&dev, "api").unwrap();
    device.write(&made, "api").unwrap();
    device.assert_remembered(&dev, "dev", false);
    device.assert_remembered(&made, "made", false);
}

/// 預け直しがどの鍵で止まっても、前の控えを前の端末鍵で開ける。
#[test]
fn stopped_rekey_keeps_the_previous_record_readable() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let tag = device.home.account().unwrap().tag;
    let before = device.agent_config();
    world.agent.refuse(Some(format!("svc store_key {tag}:v:")));
    device.unlock_with_password().unwrap_err();
    world.agent.refuse(None);

    assert_eq!(device.agent_config(), before);
    device.assert_remembered(&dev, "dev", false);
    let (ctx, prompts) = device.ctx(&[]);
    let account = device.home.account().unwrap();
    let mut link = session::link_for(&ctx, &account).unwrap();
    session::agent_secret_key(&ctx, &mut link, &account, false).unwrap();
    assert!(prompts.asked.borrow().is_empty());
}

/// ほかの端末が Windows Hello で Vault を作っていても、サービスへ移行できる。
#[test]
fn migration_works_with_a_vault_created_on_another_device() {
    let world = World::new();
    let dev = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    world.agent.use_service();
    world.approval_device("other").create_vault("made").unwrap();

    let (ctx, _) = device.ctx(&[PASSWORD]);
    session::agent_migrate_from(&ctx, PolicySource::None).unwrap();
    let config = device.agent_config();
    assert!(config.sealed_by_service && !config.user_mode_keys);
    assert!(world.agent.user_disk.key_ids().is_empty());
    device.write(&dev, "api").unwrap();
}

// ---------------------------------------------------------------------------
// 6. 署名鍵の一覧の版が進んだあとの `:c:`
// ---------------------------------------------------------------------------

/// 署名鍵の一覧を次の版にし、`device` が新しい確認値を取り込んで同期するところまで進める。
fn advance_registry(
    device: &Device<'_>,
    acknowledged: &[String],
    change: impl FnOnce(&mut Vec<CreatorSigner>),
) {
    let world = device.world;
    let account = &world.f.account;
    let mut registry = session::with_api(&world.f.home, account, |api| api.creator_registry())
        .unwrap()
        .unwrap();
    registry.version += 1;
    change(&mut registry.signers);
    let pin = registry.authenticate(&world.keys.account_key).unwrap();
    // パスキーの確認は、このテストでは対象にしない。
    world.f.server.exec("DELETE FROM webauthn_credentials", &[]);
    let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &world.f.sk);
    let auth = session::auth_key_b64(&first.unwrap()).unwrap();
    session::with_api(&world.f.home, account, |api| {
        api.put_creator_registry(&registry, &auth, acknowledged)
    })
    .unwrap();
    world.f.home.save_creator_pin(&pin, true).unwrap();
    device.home.save_creator_pin(&pin, true).unwrap();
    session::sync_now(&device.home, &device.home.account().unwrap()).unwrap();
}

/// 別の端末が署名鍵を登録しても、この端末で作った Vault を使い続けられる。
#[test]
fn created_vault_stays_usable_after_another_device_registers() {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();

    advance_registry(&device, &[], |signers| {
        let other = serk_core::creator::CreatorSigningKey::generate().unwrap();
        signers.push(CreatorSigner {
            signer_id: other.signer_id(),
            service_id: "1".repeat(32),
            public_key: other.public_key(),
            revoked: false,
        });
    });
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();
    device.assert_remembered(&id, "made", false);
}

/// 作った署名鍵が失効したら、解錠し直しても使えないままで、控えも進まない。
#[test]
fn created_vault_stays_closed_after_its_signer_is_revoked() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();
    let stored = device.agent_config().stored[&id].clone();
    let version = world.vault(&id).version;

    advance_registry(&device, std::slice::from_ref(&id), |signers| {
        signers[0].revoked = true;
    });
    for _ in 0..2 {
        for result in [
            device.read(&id, "before"),
            device.write(&id, "after"),
            device.edit(&id, Some("renamed"), None),
        ] {
            result.unwrap_err();
        }
        assert_eq!(device.agent_config().stored[&id], stored);
        assert_eq!(world.f.server_state().vaults[&id].version, version);
        world.agent.lock();
        let _ = device.unlock();
    }
    // ほかの Vault は使える。
    device.write(&web, "api").unwrap();
}
