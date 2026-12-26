//! エージェントに預けた Vault の鍵と、端末の控え（#359）の通しのテスト。
//!
//! サーバと常駐サービスは、どちらも本物の要求の処理を動かす（[`ServiceAgent`]）。鍵の ID は、
//! `:v:`（パスワードで預けた）・`:w:`（WebUI から預けた）・`:c:`（Windows Hello で作った）の 3 種類。

use std::rc::Rc;
use std::time::Duration;

use serk_core::creator::{CreatorRegistry, CreatorRegistryPin, CreatorSigner, SignedVaultWrap};
use serk_core::local_transfer::{
    CreatedVaultDeposit, PairingKey, Scope, Subject, wrapped_key_digest,
};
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

mod key_ids;
mod missing_from_cache;
mod names;
mod policy_marks;
mod registry_restore;
mod undeposited;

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
    /// WebUI とのペアリングの鍵。登録した受取先はペアリングに結び付くので、端末ごとに 1 回だけ作る。
    pairing: PairingKey,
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
        let (signer_id, public_key) = agent.service.creator_signer(&account_id).unwrap();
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

    /// サーバが、`old` の名前と版をもう一度返すようにする。
    fn serve_again(&self, old: &CachedVault) {
        self.f.server.exec(
            &format!(
                "UPDATE vaults SET encrypted_metadata = ?, version = {} WHERE id = ?",
                old.version
            ),
            &[&old.encrypted_metadata, &old.id],
        );
        // 差分の同期が、前の版の行をもう一度返すようにする。
        self.f.server.exec(
            "UPDATE vaults SET sync_cursor = (SELECT sync_seq + 1 FROM users)",
            &[],
        );
        self.f
            .server
            .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    }

    fn device(&self, name: &str) -> Device<'_> {
        let home = Home::new(self.f.dir.path().join(name));
        home.ensure_dir().unwrap();
        Device {
            world: self,
            home,
            pairing: PairingKey::generate().unwrap(),
        }
    }

    /// パスワードを一度も使っていない端末（`serk login --approval`。端末鍵なし）。
    fn approval_device(&self, name: &str) -> Device<'_> {
        let device = self.device(name);
        let (ctx, _) = device.ctx(&[]);
        // 初めてのログインでは、エージェントの設定は接続先だけ。
        let (config, _) = super::prepare_agent(&ctx, Mode::Agent, None)
            .unwrap()
            .unwrap();
        assert!(config.stored.is_empty() && !config.sealed_by_service && !config.user_mode_keys);
        device.log_in(name);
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
    /// `serk login --approval`。
    fn log_in(&self, name: &str) {
        self.world.f.server.exec(
            "INSERT OR IGNORE INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
             SELECT id, x'01', '{}', 'test', 0 FROM users",
            &[],
        );
        let db = self.world.f.server.db();
        PAUSE.with(|pause| {
            *pause.borrow_mut() = Box::new(move |_| {
                db.exec(
                    "UPDATE cli_approval_requests
                     SET user_id = (SELECT id FROM users), credential_id = (SELECT id FROM webauthn_credentials),
                         auth_epoch = (SELECT auth_epoch FROM users), last_poll_at = NULL",
                );
            });
        });
        let (ctx, _) = self.ctx(&[]);
        let (config, _) = super::prepare_agent(&ctx, Mode::Agent, None)
            .unwrap()
            .unwrap();
        login_to_agent(
            &ctx,
            &Client::new(&self.world.f.server.url),
            EMAIL,
            name,
            config,
        )
        .unwrap();
        PAUSE.with(|pause| *pause.borrow_mut() = Box::new(|_| {}));
    }

    /// `serk agent pair-web --replace` と、受取先の登録し直し。
    fn replace_pairing(&mut self) {
        let world = self.world;
        self.pairing = PairingKey::generate().unwrap();
        let tag = self.home.account().unwrap().tag;
        let mut link = self.link().pin_service_mode();
        link.unlock().unwrap();
        link.local_pair(
            &world.origin(),
            &world.account_id,
            &tag,
            &self.pairing,
            true,
        )
        .unwrap();
        self.install_setup(&world.pin);
    }

    /// セットアップを済ませる：署名鍵の確認値、WebUI とのペアリング、Vault 作成用の受取先の登録の順。
    fn prepare(&self) {
        let world = self.world;
        self.home.save_creator_pin(&world.pin, true).unwrap();
        let account = self.home.account().unwrap();
        let script = world.agent.script.clone();
        let mut link = crate::agent::Link::service(script, None, Default::default());
        link.unlock().unwrap();
        link.local_pair(
            &world.origin(),
            &world.account_id,
            &account.tag,
            &self.pairing,
            false,
        )
        .unwrap();
        self.install_setup(&world.pin);
    }

    /// `pin` を確認値にして、Vault 作成用の受取先を登録する。
    fn install_setup(&self, pin: &CreatorRegistryPin) {
        self.install_setup_for(&self.home.account().unwrap().tag, pin);
    }

    fn install_setup_for(&self, tag: &str, pin: &CreatorRegistryPin) {
        let world = self.world;
        let (state, capabilities) = session::with_api(&world.f.home, &world.f.account, |api| {
            Ok((
                api.account_encryption()?,
                api.vault_creation_capabilities()?,
            ))
        })
        .unwrap();
        let recipient = state.key.unwrap();
        let setup = CreatorSetup {
            scope: Scope {
                origin: self.home.account().unwrap().server,
                account_id: world.account_id.clone(),
                account_key_id: world.keys.account_key_id.clone(),
                subject: Subject::CreatorCheckpoint,
            },
            account_tag: tag.to_owned(),
            recipient: VaultRecipient {
                key_id: recipient.key_id,
                generation: recipient.generation,
                public_key: recipient.public_key,
            },
            checkpoint: pin.clone(),
            signer_id: world.agent_signer(),
            receipt_public_key: capabilities.receipt_public_key,
        };
        world.agent.service.install_creator_setup(&setup).unwrap();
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
        let key = self.world.vault_key(&self.world.vault(id));
        self.deposit_key(id, &key)
    }

    /// WebUI の役が `key` を返す。公開鍵ラップの Vault では、ラップの全文と一覧の確認値も添える。
    fn deposit_key(&self, id: &str, key: &SymmetricKey) -> anyhow::Result<()> {
        let world = self.world;
        let pairing = PairingKey::from_slice(self.pairing.as_bytes()).unwrap();
        let vault = world.vault(id);
        let (generation, key_epoch) = (vault.generation as u64, vault.key_epoch as u64);
        let (subject, payload) = if vault.wrapping.is_symmetric() {
            let subject = Subject::VaultKey {
                vault_id: id.to_owned(),
                generation,
                key_epoch,
            };
            (subject, key.as_bytes().to_vec())
        } else {
            let signer = SignedVaultWrap::parse(&vault.wrapped_key)
                .unwrap()
                .signer_id
                .to_owned();
            let subject = Subject::CreatedVaultKey {
                vault_id: id.to_owned(),
                generation,
                key_epoch,
                recipient_key_id: vault.wrapping.recipient_key_id.clone().unwrap(),
                recipient_generation: vault.wrapping.recipient_key_generation.unwrap(),
                extension: signer == world.agent_signer(),
                signer_id: signer,
                wrapped_key_sha256: wrapped_key_digest(&vault.wrapped_key),
            };
            let pin = world.f.home.creator_pin().unwrap().unwrap();
            let deposit = CreatedVaultDeposit::new(key, vault.wrapped_key.clone(), pin);
            (subject, deposit.to_vec().unwrap().to_vec())
        };
        let expected = Scope {
            origin: world.origin(),
            account_id: world.account_id.clone(),
            account_key_id: world.keys.account_key_id.clone(),
            subject,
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
                let mut expected = expected.clone();
                // 拡張に出せるかは、WebUI もサービスの答えをそのまま使う
                if let (
                    Subject::CreatedVaultKey { extension, .. },
                    Subject::CreatedVaultKey {
                        extension: answer, ..
                    },
                ) = (&mut expected.subject, &offer.request.scope.subject)
                {
                    *extension = *answer;
                }
                let reply = offer.respond(&pairing, &expected, now, &payload).unwrap();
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

    /// [`Self::deposit_new_vault`] の、名前をまだ確認していない形（端末鍵も、名前の一覧も無い）。
    fn deposit_unconfirmed_vault(&self, name: &str) -> String {
        self.world.agent.refuse_once("svc decrypt".to_owned());
        let id = self.deposit_new_vault(name);
        assert!(self.agent_config().sealed_vault_names.is_none());
        id
    }
}

impl World {
    fn agent_signer(&self) -> String {
        let registry =
            session::with_api(&self.f.home, &self.f.account, |api| api.creator_registry());
        let registry = registry.unwrap().unwrap();
        let own = registry.signers.iter().find(|s| s.service_id == SERVICE_ID);
        own.unwrap().signer_id.clone()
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
    assert!(!world.agent.user.key_ids().is_empty());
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
    assert!(world.agent.service.key_ids().is_empty());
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
    world.serve_again(&old);
    device.write(&id, "api").unwrap_err();
    device.edit(&id, Some("dev"), None).unwrap_err();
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

/// 前の Secret Key の控えを開ける端末鍵は、預け直しでも消さずに使い続ける。
#[test]
fn rekey_keeps_a_working_device_key() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let prefix = format!("svc store_key {}", device.device_key_id());
    world.agent.refuse(Some(prefix));
    device.unlock_with_password().unwrap();
    device.assert_remembered(&dev, "dev", false);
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

    device.migrate(&[PASSWORD]).unwrap();
    device.assert_migrated();
    device.write(&dev, "api").unwrap();
}

impl Device<'_> {
    fn migrate(&self, answers: &[&str]) -> anyhow::Result<()> {
        session::agent_migrate_from(&self.ctx(answers).0, PolicySource::None)
    }

    /// user モードのエージェントに、鍵が 1 つも残っていない。
    fn assert_migrated(&self) {
        let config = self.agent_config();
        assert!(config.sealed_by_service && !config.user_mode_keys);
        assert_eq!(self.world.agent.user.key_ids(), [""; 0]);
        assert!(self.user_agent_is_locked());
    }

    fn user_agent_is_locked(&self) -> bool {
        self.link().user_mode_twin().status().unwrap().locked
    }
}

/// ロック中の user モードのエージェントから移行しても、端末鍵まで消える。解錠の承認は 1 回のまま（#366）。
#[test]
fn migration_removes_the_device_key_with_one_unlock() {
    let world = World::new();
    let dev = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    world.agent.user.lock();
    world.agent.use_service();
    let before = world.agent.log().len();
    device.migrate(&[PASSWORD]).unwrap();
    device.assert_migrated();
    let log = world.agent.log().split_off(before);
    let unlocks = log.iter().filter(|line| *line == "user unlock").count();
    assert_eq!(unlocks, 1, "{log:?}");
    device.write(&dev, "api").unwrap();
}

/// 移行が途中で止まったら、user モードの鍵を 1 つも失わず、ロックに戻す。やり直せば終わる。
#[test]
fn a_stopped_migration_keeps_and_locks_the_user_mode_keys() {
    let world = World::new();
    let dev = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    let keys = world.agent.user.key_ids();
    let tag = device.home.account().unwrap().tag;
    world.agent.use_service();
    for refused in [
        "svc unlock".to_owned(),
        format!("svc store_key {tag}:v:"),
        format!("svc decrypt {tag}:local"),
    ] {
        world.agent.user.lock();
        world.agent.refuse(Some(refused.clone()));
        device.migrate(&[PASSWORD]).unwrap_err();
        world.agent.refuse(None);
        assert_eq!(world.agent.user.key_ids(), keys, "{refused}");
        assert!(device.user_agent_is_locked(), "{refused}");
        assert!(device.agent_config().user_mode_keys, "{refused}");
    }
    device.migrate(&[PASSWORD]).unwrap();
    device.assert_migrated();
    device.write(&dev, "api").unwrap();
}

/// 鍵の削除に失敗した直後にロックされても、残った鍵を「消えた」と記録しない。
#[test]
fn a_failed_removal_followed_by_a_lock_is_not_a_success() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    let keys = world.agent.user.key_ids();
    world.agent.use_service();
    world.agent.refuse_once("user forget_keys".into());
    let user = world.agent.user.clone();
    world
        .agent
        .before("user forget_keys".into(), move || user.lock());
    let error = format!("{:#}", device.migrate(&[PASSWORD]).unwrap_err());
    assert!(world.agent.interrupted());
    assert!(error.contains("`serk agent forget --user-mode`"), "{error}");
    assert!(device.agent_config().user_mode_keys);
    assert_eq!(world.agent.user.key_ids(), keys);
}

/// 鍵の削除を断られたら、同じ要求（と承認の画面）を繰り返さない。
#[test]
fn a_refused_removal_is_not_asked_again() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    world.agent.use_service();
    world.agent.refuse(Some("user forget_keys".into()));
    let before = world.agent.log().len();
    device.migrate(&[PASSWORD]).unwrap_err();
    let log = world.agent.log().split_off(before);
    let asked = log
        .iter()
        .filter(|line| line.starts_with("user forget_keys"))
        .count();
    assert_eq!(asked, 1, "{log:?}");
}

/// 鍵を消せなければ、残っていると記録して消し方を案内する。案内のコマンドで、端末鍵まで消える。
#[test]
fn keys_left_in_user_mode_are_recorded_and_can_be_removed() {
    for resume in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        world.agent.use_service();
        world.agent.refuse(Some("user forget_keys".into()));
        let error = format!("{:#}", device.migrate(&[PASSWORD]).unwrap_err());
        world.agent.refuse(None);
        assert!(error.contains("`serk agent forget --user-mode`"), "{error}");
        assert!(device.agent_config().user_mode_keys);
        assert!(device.user_agent_is_locked());
        if resume {
            device.migrate(&[]).unwrap();
        } else {
            device
                .without_password(|ctx| session::agent_forget(ctx, None, true))
                .unwrap();
        }
        device.assert_migrated();
    }
}

/// `serk logout`（`purge` なら `serk purge`）を流し、利用者に見せた、鍵の残りについての文を返す。
fn leave(device: &Device<'_>, purge: bool) -> String {
    let mut shown = Vec::new();
    let told = notices(|| {
        device
            .without_password(|ctx| {
                if purge {
                    let (_, failed, problems) = session::purge_steps(ctx, true)?;
                    assert!(failed.is_empty(), "{failed:?}");
                    shown = problems;
                    Ok(())
                } else {
                    session::logout(ctx)
                }
            })
            .unwrap();
    });
    shown.extend(told);
    shown.retain(|text| text.contains("残って"));
    shown.join("\n")
}

/// ロック中の user モードのエージェントに端末鍵が残ったら、承認を求めずに、残っていることと消し方を
/// 知らせる。案内のコマンドで消える。サービスに移る前の端末でも、移ったあとの端末でも同じ（#385）。
#[test]
fn a_device_key_left_by_a_logout_or_a_purge_is_told() {
    for (purge, service) in [(false, false), (false, true), (true, false), (true, true)] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let tag = device.home.account().unwrap().tag;
        if service {
            world.agent.use_service();
        }
        world.agent.user.lock();
        world.agent.take_approvals();
        let before = world.agent.log().len();
        let mut link = device.link();
        let told = leave(&device, purge);
        let case = format!("purge={purge} service={service}: {told}");
        assert_eq!(world.agent.user.key_ids(), [format!("{tag}:local")]);
        assert!(told.contains("デバイスの鍵などが残っています"), "{case}");
        let log = world.agent.log().split_off(before);
        assert!(!log.iter().any(|line| line.contains("unlock")), "{log:?}");
        assert!(world.agent.take_approvals().is_empty());

        let command = format!("`serk agent forget {tag} --user-mode`");
        assert!(told.contains(&command), "{case}");
        if !purge {
            assert!(device.agent_config().user_mode_keys, "{case}");
        }
        if purge && !service {
            // account.json が無いと、コマンドは実物のブリッジを探すので、つなぎ先だけを代わりのものにする
            session::forget_user_mode_keys(&mut link, &tag).unwrap();
        } else {
            device
                .without_password(|ctx| session::agent_forget(ctx, Some(&tag), true))
                .unwrap();
        }
        assert_eq!(world.agent.user.key_ids(), [""; 0], "{case}");
    }
}

/// 解錠中なら端末鍵まで消えるので、何も足さない。
#[test]
fn a_logout_or_a_purge_that_removes_every_key_says_nothing() {
    for purge in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        assert_eq!(leave(&device, purge), "");
        assert_eq!(world.agent.user.key_ids(), [""; 0]);
        if !purge {
            assert!(!device.agent_config().user_mode_keys);
        }
    }
}

/// 鍵が残ったかを確かめられなければ、消えたと記録せず、残っている可能性を知らせる。
#[test]
fn keys_that_cannot_be_checked_after_a_logout_or_a_purge_are_told() {
    for purge in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let tag = device.home.account().unwrap().tag;
        world.agent.refuse(Some("user forget_keys".into()));
        let told = leave(&device, purge);
        assert!(told.contains("鍵が残っている可能性があります"), "{told}");
        let command = format!("`serk agent forget {tag} --user-mode`");
        assert!(told.contains(&command), "{told}");
        if !purge {
            assert!(device.agent_config().user_mode_keys);
        }
    }
}

/// `--user-mode` を付けない `serk agent forget` と、ログアウトのあとの後始末も、残った端末鍵を知らせる。
#[test]
fn a_device_key_left_by_other_removals_is_told() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    let tag = device.home.account().unwrap().tag;
    let command = format!("`serk agent forget {tag} --user-mode`");
    world.agent.user.lock();
    let error = device
        .without_password(|ctx| session::agent_forget(ctx, Some(&tag), false))
        .unwrap_err();
    assert!(error.to_string().contains(&command), "{error:#}");

    leave(&device, false);
    let told = notices(|| session::forget_after_logout(&device.home, &mut device.link(), &tag));
    assert_eq!(told.len(), 1, "{told:?}");
    assert!(told[0].contains(&command), "{told:?}");
    assert_eq!(world.agent.user.key_ids(), [format!("{tag}:local")]);
}

/// ロック中のサービスに端末鍵や Windows Hello で作った Vault の鍵が残ったら、解錠も承認も求めずに、
/// 残っていることと消し方を知らせる。案内の手順で、すべて消える（#385）。
#[test]
fn keys_left_in_a_locked_service_are_told_and_can_be_removed() {
    for purge in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("service");
        device.create_vault("made").unwrap();
        let tag = device.home.account().unwrap().tag;
        world.agent.lock();
        world.agent.take_approvals();
        let policy = world.agent.service.policy();
        let before = world.agent.log().len();
        let mut told = String::new();
        let notes = notices(|| told = leave(&device, purge)).join("\n");

        let left = world.agent.service.key_ids();
        assert!(left.contains(&format!("{tag}:local")), "{left:?}");
        assert!(left.len() > 1, "{left:?}");
        assert!(
            told.contains("サービスに、デバイスの鍵などが残っています"),
            "{told}"
        );
        assert!(!notes.contains("Vault の鍵と控えも"), "{notes}");
        let log = world.agent.log().split_off(before);
        assert!(!log.iter().any(|line| line.contains("unlock")), "{log:?}");
        assert!(world.agent.take_approvals().is_empty());
        assert_eq!(world.agent.service.policy(), policy);

        if purge {
            assert!(told.contains("`serk login --server <"), "{told}");
            assert!(
                told.contains(&format!("`serk agent forget {tag}`")),
                "{told}"
            );
            device.login_with_password().unwrap();
            device
                .without_password(|ctx| session::agent_forget(ctx, Some(&tag), false))
                .unwrap();
        } else {
            assert!(told.contains("`serk login`"), "{told}");
            assert!(told.contains("`serk logout`"), "{told}");
            device.login_with_password().unwrap();
        }
        assert_eq!(leave(&device, purge), "");
        assert_eq!(world.agent.service.key_ids(), [""; 0]);
    }
}

/// 残りを見分ける 2 回目の要求は、サービスに残った鍵を変えない。`serk agent forget` は残りを知らせて
/// 失敗し、解錠してからやり直すと消える。
#[test]
fn forgetting_from_a_locked_service_fails_until_it_is_unlocked() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("service");
    let tag = device.home.account().unwrap().tag;
    let forget = || device.without_password(|ctx| session::agent_forget(ctx, Some(&tag), false));
    world.agent.lock();
    let error = format!("{:#}", forget().unwrap_err());
    assert!(error.contains("`serk unlock`"), "{error}");
    let left = world.agent.service.key_ids();
    assert_eq!(left, [format!("{tag}:local")]);
    forget().unwrap_err();
    assert_eq!(world.agent.service.key_ids(), left);
    device.unlock_with_password().unwrap();
    forget().unwrap();
    assert_eq!(world.agent.service.key_ids(), [""; 0]);
}

/// サービスに鍵が残っても、user モードの側が空なら、その記録は消す。
#[test]
fn a_locked_service_does_not_keep_the_user_mode_record() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("service");
    device.change_config(|config| config.user_mode_keys = true);
    world.agent.lock();
    assert!(leave(&device, false).contains("サービスに"));
    assert!(!device.agent_config().user_mode_keys);
}

/// ログアウトしたあとに案内のコマンドで消したら、記録も消す。エージェントに届かなくなっても、
/// 「残っている可能性」を知らせない。
#[test]
fn removing_the_left_keys_after_a_logout_clears_the_record() {
    for service in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let tag = device.home.account().unwrap().tag;
        if service {
            world.agent.use_service();
        }
        world.agent.user.lock();
        leave(&device, false);
        assert!(device.agent_config().user_mode_keys);
        device
            .without_password(|ctx| session::agent_forget(ctx, Some(&tag), true))
            .unwrap();
        assert!(!device.agent_config().user_mode_keys, "service={service}");
        world.agent.use_service();
        world.agent.refuse(Some("user forget_keys".into()));
        assert_eq!(leave(&device, true), "");
    }
}

/// 前のアカウントの鍵を消しても、いまのアカウントの記録は変えない。
#[test]
fn removing_keys_of_another_account_keeps_the_record() {
    for logged_out in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        world.agent.use_service();
        device
            .home
            .update_account(|account| {
                account.logged_out = logged_out;
                Ok(())
            })
            .unwrap();
        let before = device.home.account().unwrap();
        device
            .without_password(|ctx| session::agent_forget(ctx, Some("0123456789ab"), true))
            .unwrap();
        let after = device.home.account().unwrap();
        assert_eq!(after.agent, before.agent);
        assert!(after.agent.unwrap().user_mode_keys);
    }
}

/// 解錠中の削除を断られても、ロックしたあとの削除で残った端末鍵を知らせる。承認は求めない。
#[test]
fn a_refused_removal_followed_by_a_lock_tells_the_left_device_key() {
    for (purge, service) in [(false, false), (false, true), (true, false), (true, true)] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let tag = device.home.account().unwrap().tag;
        if service {
            world.agent.use_service();
        }
        world.agent.take_approvals();
        world.agent.refuse_once("user forget_keys".into());
        let told = leave(&device, purge);
        assert!(told.contains("デバイスの鍵などが残っています"), "{told}");
        assert!(told.contains("--user-mode"), "{told}");
        assert_eq!(world.agent.user.key_ids(), [format!("{tag}:local")]);
        assert!(world.agent.take_approvals().is_empty());
    }
}

/// サービスに登録されていない利用者は、切り替えた先の user モードのエージェントに残った鍵を知らされる。
#[test]
fn a_device_key_left_after_switching_to_user_mode_is_told() {
    for purge in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let tag = device.home.account().unwrap().tag;
        world.agent.use_service();
        world.agent.unenroll_at("");
        world.agent.user.lock();
        let told = leave(&device, purge);
        assert!(
            told.contains(&format!("`serk agent forget {tag} --user-mode`")),
            "{told}"
        );
        assert_eq!(world.agent.user.key_ids(), [format!("{tag}:local")]);
        device
            .without_password(|ctx| session::agent_forget(ctx, Some(&tag), true))
            .unwrap_or_else(|e| panic!("purge={purge}: {e:#}"));
        assert_eq!(world.agent.user.key_ids(), [""; 0]);
    }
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
    // 一覧は署名鍵の ID の順に並べる。
    registry
        .signers
        .sort_by(|a, b| a.signer_id.cmp(&b.signer_id));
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

// ---------------------------------------------------------------------------
// 直したあとの守り
// ---------------------------------------------------------------------------

impl Device<'_> {
    fn link(&self) -> crate::agent::Link {
        session::link_for(&self.ctx(&[]).0, &self.home.account().unwrap()).unwrap()
    }

    fn device_key_id(&self) -> String {
        crate::keys::device_key_id(&self.home.account().unwrap().tag)
    }

    fn forget_device_key(&self) {
        let forgotten = self.link().forget_key_ids(&[self.device_key_id()]).unwrap();
        assert!(forgotten.forgotten > 0);
    }

    /// `id` だけを毎回の承認にする。
    fn prompt_every_time(&self, id: &str) {
        let policy = serde_json::json!({"vaults": {id: {"require_prompt_every_time": true}}});
        self.link().set_policy(&policy.to_string(), None).unwrap();
        self.world.agent.take_approvals();
    }
}

/// `:w:` でも、復号できない名前を返されたら書き込まない。
#[test]
fn webui_deposited_vault_is_not_written_with_unverified_metadata() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    let other = world.create_vault("other");
    device.write(&id, "before").unwrap();
    let before = device.agent_config().stored[&id].clone();
    let envelope = world.vault(&other).encrypted_metadata;
    world.put_metadata(&world.vault(&id), &envelope);
    device.write(&id, "after").unwrap_err();
    device.edit(&id, Some("renamed"), None).unwrap_err();
    assert_eq!(device.agent_config().stored[&id], before);
    assert_eq!(world.vault(&id).encrypted_metadata, envelope);
}

/// 毎回の承認にした Vault の名前は、解錠では確かめず、書くときに 1 回だけ確かめる。
#[test]
fn unlocking_does_not_ask_for_names_of_prompted_vaults() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.write(&id, "before").unwrap();
    device.prompt_every_time(&id);
    world.edit_in_webui(&id, Some("renamed"), None);

    world.agent.lock();
    device.unlock().unwrap();
    assert_eq!(world.agent.take_approvals(), ["unlock"]);
    assert_eq!(device.names(&id).unwrap(), (None, None));

    let reads = |approvals: Vec<String>| {
        approvals
            .iter()
            .filter(|cmd| *cmd == "batch_approve")
            .count()
    };
    device.write(&id, "first").unwrap();
    let first = reads(world.agent.take_approvals());
    device.write(&id, "second").unwrap();
    // 既にあるアイテムのタイトルの確認は、件数によらず 1 回の承認で済む。
    assert_eq!(reads(world.agent.take_approvals()), first);
}

/// ポリシーの無い端末では、解錠のときに名前と印を確かめ直す。
#[test]
fn unlocking_refreshes_names_without_extra_approvals() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let made = device.create_vault("made").unwrap();
    world.edit_in_webui(&web, Some("web-2"), Some(true));
    world.edit_in_webui(&made, Some("made-2"), None);
    world.agent.lock();
    world.agent.take_approvals();
    device.unlock().unwrap();
    assert_eq!(world.agent.take_approvals(), ["unlock"]);
    device.assert_remembered(&web, "web-2", true);
    device.assert_remembered(&made, "made-2", false);
}

/// 端末鍵だけを失った端末は、解錠で名前の一覧を作り直す。
#[test]
fn losing_only_the_device_key_is_repaired_by_unlocking() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    device.edit(&web, Some("renamed"), None).unwrap();
    device.forget_device_key();
    device.unlock().unwrap();
    device.assert_remembered(&web, "renamed", false);
    device.write(&web, "api").unwrap();
}

/// ほかの鍵で置き換わった端末鍵でも、名前は Vault の鍵で確かめ直す。
#[test]
fn a_replaced_device_key_does_not_hide_the_names_forever() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    device.edit(&web, Some("renamed"), None).unwrap();
    device.forget_device_key();
    device.plant_device_key();
    assert_eq!(device.names(&web).unwrap(), (None, None));
    device.write(&web, "api").unwrap();
    device.assert_remembered(&web, "renamed", false);
}

impl Device<'_> {
    /// 同じ Windows ユーザーのコードが、中身を知っている鍵を端末鍵として預けておく。
    fn plant_device_key(&self) -> SymmetricKey {
        let account = self.home.account().unwrap();
        let known = SymmetricKey::from_bytes([7; 32]);
        self.link()
            .store_key(
                &self.device_key_id(),
                &crate::keys::device_vault_id(&account.tag),
                &known,
                true,
            )
            .unwrap();
        known
    }
}

/// 端末鍵はあるが Secret Key の控えが無い端末では、パスワードでの預け直しで端末鍵を作り直す。
/// 先に預けられていた鍵で Secret Key を封印すると、解錠なしに開かれる。
#[test]
fn the_secret_key_is_never_sealed_with_an_existing_device_key() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_unconfirmed_vault("web");
    let known = device.plant_device_key();
    device.edit(&web, Some("renamed"), None).unwrap();
    assert!(device.agent_config().sealed_secret_key.is_none());

    device.unlock_with_password().unwrap();
    let account = device.home.account().unwrap();
    let sealed = device.agent_config().sealed_secret_key.unwrap();
    let vault_id = crate::keys::device_vault_id(&account.tag);
    let aad = serk_core::Aad::item(&vault_id, crate::keys::SEALED_SECRET_KEY, 0);
    let open = |envelope: &str| serk_core::decrypt(&known, &envelope.parse().unwrap(), &aad);
    assert!(open(&sealed).is_err());
    // 確かめ方が正しいこと：同じ鍵で封印した値なら開ける。
    let control = serk_core::encrypt(&known, b"x", &aad).unwrap().to_string();
    assert!(open(&control).is_ok());
}

/// 端末の控えを封印できなければ、サーバを更新する前に止まる。
#[test]
fn edit_stops_before_the_server_when_the_record_cannot_be_sealed() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.write(&id, "before").unwrap();
    let version = world.vault(&id).version;
    let prefix = format!("svc encrypt {}", device.device_key_id());
    world.agent.refuse(Some(prefix));
    device.edit(&id, Some("renamed"), None).unwrap_err();
    world.agent.refuse(None);
    assert_eq!(world.vault(&id).version, version);
    device.edit(&id, Some("renamed"), None).unwrap();
}

/// user モードのエージェントに端末鍵を作ったら、移行のあとに消せるように記録する。
#[test]
fn a_device_key_made_in_user_mode_is_recorded() {
    let world = World::new();
    let id = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    device.forget_device_key();
    device.change_config(|config| config.user_mode_keys = false);
    device.edit(&id, Some("renamed"), None).unwrap();
    assert!(device.agent_config().user_mode_keys);
    device.assert_remembered(&id, "renamed", false);
}

/// 控えの一覧の版が今の一覧より新しいか、同じ版で中身が違えば、使わない。
#[test]
fn the_registry_checkpoint_only_moves_forward() {
    let world = World::new();
    let device = world.approval_device("new");
    device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "api").unwrap();
    let original = device.agent_config();
    for change in [
        (|pin| pin.version += 1) as fn(&mut CreatorRegistryPin),
        |pin| pin.digest = "0".repeat(pin.digest.len()),
    ] {
        device.change_config(|config| {
            let stored = config.stored.get_mut(&id).unwrap();
            change(stored.creator_checkpoint.as_mut().unwrap());
        });
        let changed = device.agent_config();
        device.read(&id, "api").unwrap_err();
        device.write(&id, "after").unwrap_err();
        device.edit(&id, Some("renamed"), None).unwrap_err();
        let _ = device.unlock();
        assert_eq!(device.agent_config().stored[&id], changed.stored[&id]);
        device.change_config(|config| *config = original.clone());
    }
    device.read(&id, "api").unwrap();
}

/// 移行していない端末では、サーバに Vault を作る前に止まる。
#[test]
fn creation_stops_before_the_server_on_a_device_with_user_mode_keys() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    world.agent.use_service();
    let error = device.create_vault("made").unwrap_err();
    assert!(
        error.to_string().contains("serk agent migrate"),
        "{error:#}"
    );
    assert_eq!(world.f.server.scalar("SELECT COUNT(*) FROM vaults"), 1);
    assert_eq!(device.agent_config().stored.len(), 1);
}

/// 控えの無い `:c:` は、鍵の ID がサービスにあっても、預け直しで預けたことにしない。
#[test]
fn rekey_does_not_invent_a_record_for_a_created_vault() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let id = device.create_vault("made").unwrap();
    device.change_config(|config| {
        config.stored.remove(&id).unwrap();
    });
    device.unlock_with_password().unwrap();
    let config = device.agent_config();
    assert!(!config.stored.contains_key(&id));
    let cache = device.home.load_cache().unwrap();
    assert_eq!(config.undeposited_created_vaults(&cache), [id.as_str()]);
    let (ctx, _) = device.ctx(&[]);
    let status = session::status_view(&ctx, true).unwrap().unwrap();
    assert_eq!(
        session::status_json(Some(&status))["undeposited_vaults"],
        serde_json::json!([id])
    );
    // パスワードで預けられない Vault のために、解錠のたびにパスワードを聞かない。
    device.unlock().unwrap();
}

/// 名前だけが変わったなら、パスワードで使ってきた端末でも、解錠でパスワードを聞かない。
#[test]
fn a_renamed_vault_does_not_need_the_password() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("password");
    world.edit_in_webui(&id, Some("renamed"), None);
    device.unlock().unwrap();
    device.assert_remembered(&id, "renamed", false);
}

/// 控えの鍵がサービスに無ければ、サービスに預けた印を立てない。
#[test]
fn a_record_without_its_key_in_the_service_is_not_adopted() {
    let world = World::new();
    let device = world.approval_device("new");
    device.create_vault("made").unwrap();
    let tag = device.home.account().unwrap().tag;
    let forgotten = device.link().forget_keys(&format!("{tag}:")).unwrap();
    assert_eq!(forgotten.forgotten, 1);
    device.change_config(|config| config.sealed_by_service = false);
    device.unlock().unwrap_err();
    assert!(!device.agent_config().sealed_by_service);
}

/// 前の版の CLI が残した状態でも、2 つ目の Vault の作成と、WebUI からの預託に進める。
#[test]
fn device_stopped_after_the_first_creation_can_create_and_deposit() {
    let world = World::new();
    let device = world.approval_device("new");
    let first = device.create_vault("first").unwrap();
    device.change_config(|config| config.sealed_by_service = false);
    let web = device.deposit_unconfirmed_vault("web");
    device.change_config(|config| {
        config.sealed_by_service = false;
        config.stored.remove(&web).unwrap();
    });
    device.create_vault("second").unwrap();
    device.write(&first, "api").unwrap();
    assert!(device.agent_config().sealed_by_service);
}

/// 端末鍵を作るあいだに、ほかのプロセスが先に作ったら、その端末鍵を消さずに使う。
#[test]
fn a_device_key_created_by_another_process_is_used() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_unconfirmed_vault("web");
    let tag = device.home.account().unwrap().tag;
    let key_id = device.device_key_id();
    let script = world.agent.script.clone();
    let other = SymmetricKey::from_bytes([7; 32]);
    world
        .agent
        .before(format!("svc store_key {key_id}"), move || {
            let vault_id = crate::keys::device_vault_id(&tag);
            crate::agent::Link::service(script, None, Default::default())
                .store_key(&crate::keys::device_key_id(&tag), &vault_id, &other, true)
                .unwrap();
        });
    device.edit(&id, Some("renamed"), None).unwrap();
    assert!(world.agent.interrupted());
    device.assert_remembered(&id, "renamed", false);

    // 封印に使ったのは、先に作られていた端末鍵。
    let account = device.home.account().unwrap();
    let sealed = device.agent_config().sealed_vault_names.unwrap();
    let vault_id = crate::keys::device_vault_id(&account.tag);
    let aad = serk_core::Aad::item(&vault_id, crate::keys::SEALED_VAULT_NAMES, 0);
    let known = SymmetricKey::from_bytes([7; 32]);
    serk_core::decrypt(&known, &sealed.parse().unwrap(), &aad).unwrap();
}

/// `account.json` を保存できない端末。書き込みのロックのファイルを、開けないものに置き換える。
fn block_account(home: &Home) {
    let lock = home.dir().join("account.lock");
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
}

fn unblock_account(home: &Home) {
    std::fs::remove_dir(home.dir().join("account.lock")).unwrap();
}

/// サーバを更新したあとに控えを保存できなくても、同じコマンドのやり直しで控えだけが進む。
#[test]
fn an_edit_whose_record_was_not_saved_is_finished_by_the_same_command() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.edit(&id, None, Some(false)).unwrap();
    let before = device.agent_config();

    // 新しい名前の一覧を封印する直前から、保存できなくする。
    let home = device.home.clone();
    let prefix = format!("svc encrypt {}", device.device_key_id());
    world.agent.before(prefix, move || block_account(&home));
    let error = device.edit(&id, Some("renamed"), None).unwrap_err();
    assert!(world.agent.interrupted());
    assert!(
        error
            .to_string()
            .contains("サーバには変更が反映されています"),
        "{error:#}"
    );
    assert_eq!(world.metadata(&id).name, "renamed");
    assert_eq!(device.agent_config(), before);

    unblock_account(&device.home);
    let version = world.vault(&id).version;
    device.edit(&id, Some("renamed"), None).unwrap();
    assert_eq!(world.vault(&id).version, version);
    device.assert_remembered(&id, "renamed", false);
}

/// 名前を確かめたあとに控えを保存できなくても、書き込みは通り、次に確かめ直す。
#[test]
fn writing_continues_when_the_verified_record_is_not_saved() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.edit(&id, None, Some(false)).unwrap();
    world.edit_in_webui(&id, Some("renamed"), None);
    let before = device.agent_config();

    block_account(&device.home);
    device.write(&id, "first").unwrap();
    assert_eq!(device.agent_config(), before);

    unblock_account(&device.home);
    device.write(&id, "second").unwrap();
    device.assert_remembered(&id, "renamed", false);
}

// ---------------------------------------------------------------------------
// パスワードでのログインし直しと、預け直しの重なり
// ---------------------------------------------------------------------------

impl Device<'_> {
    /// 端末に残っている状態のまま（`serk purge` のあとでもよい）、パスワードで `serk login` する。
    fn login_with_password(&self) -> anyhow::Result<()> {
        self.login_with_password_through(&self.world.f.server.url)
    }

    /// [`Self::login_with_password`] の、サインインとアカウントの確かめだけを `url` に送る。
    fn login_with_password_through(&self, url: &str) -> anyhow::Result<()> {
        let world = self.world;
        // パスキーの承認は、このテストでは対象にしない。
        world.f.server.exec("DELETE FROM webauthn_credentials", &[]);
        let (ctx, _) = self.ctx(&[]);
        let agent = super::prepare_agent(&ctx, Mode::Agent, None)?;
        let kdf = world.f.account.kdf.clone();
        let account = self.home.load_account()?;
        let server = account.map_or_else(|| world.f.account.server.clone(), |a| a.server);
        let first = session::first_stage(&world.f.account.kdf_params()?, PASSWORD, &world.f.sk)?;
        let args = session::LoginArgs {
            server: server.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: false,
            timeout: 300,
            recovery_code: false,
        };
        session::finish_login(
            &ctx,
            &Client::new(url),
            server,
            EMAIL.into(),
            kdf,
            first,
            world.f.sk.clone(),
            agent,
            &args,
        )
    }

    /// `:c:` の控え `stored` を、ほかのプロセスが足した形で `account.json` に書く。
    fn add_record_later(&self, id: &str) -> impl FnOnce() + Send + 'static {
        let (home, id) = (self.home.clone(), id.to_owned());
        let stored = self.agent_config().stored[&id].clone();
        self.change_config(|config| {
            config.stored.remove(&id);
        });
        move || {
            home.update_account(|account| {
                let config = account.agent.as_mut().unwrap();
                config.stored.insert(id, stored);
                Ok(())
            })
            .unwrap();
        }
    }
}

/// ログアウトせずにパスワードでログインし直しても、Windows Hello で作った Vault を使い続けられる。
#[test]
fn password_login_keeps_the_created_vault() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "before").unwrap();

    device.login_with_password().unwrap();
    device.read(&made, "before").unwrap();
    device.write(&made, "after").unwrap();
    device.write(&dev, "api").unwrap();
    device.assert_remembered(&made, "made", false);
}

/// 承認ログインだけで使ってきた端末で、最初の Vault を作ったあと（前の版の CLI が印を立てなかった
/// 状態）でも、パスワードでのログインと預け直しが、その Vault を失わせない。
#[test]
fn password_login_and_rekey_keep_the_first_created_vault() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("first").unwrap();
    device.write(&id, "api").unwrap();
    device.change_config(|config| config.sealed_by_service = false);
    device.login_with_password().unwrap();
    device.read(&id, "api").unwrap();

    device.change_config(|config| {
        config.sealed_by_service = false;
        config.sealed_secret_key = None;
        config.sealed_vault_names = None;
    });
    device.unlock_with_password().unwrap();
    device.read(&id, "api").unwrap();
}

/// 途中で止まったログインのあとでも、やり直せば控えが残る。
#[test]
fn an_interrupted_password_login_keeps_the_record() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    world.agent.refuse(Some("svc unlock".into()));
    device.login_with_password().unwrap_err();
    world.agent.refuse(None);
    device.login_with_password().unwrap();
    device.read(&made, "api").unwrap();
}

/// 別のアカウント・ログアウトしたあと・user モードのエージェントの控えは、ログインで引き継がない。
#[test]
fn password_login_does_not_inherit_an_unrelated_record() {
    for change in [
        (|account| account.account_id = Some("AAAAAAAAAAAAAAAAAAAAAA".into()))
            as fn(&mut crate::state::Account),
        |account| account.account_id = None,
        |account| account.logged_out = true,
        |account| account.agent.as_mut().unwrap().sealed_by_service = false,
    ] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("password");
        let made = device.create_vault("made").unwrap();
        let sealed = device.agent_config().sealed_secret_key;
        device
            .home
            .update_account(|account| {
                change(account);
                Ok(())
            })
            .unwrap();
        device.login_with_password().unwrap();
        let config = device.agent_config();
        assert!(!config.stored.contains_key(&made));
        assert_ne!(config.sealed_secret_key, sealed);
        assert_eq!(
            device.home.account().unwrap().account_id.as_ref(),
            Some(&world.account_id)
        );
    }
}

/// 前にメールアドレスを変えた端末は、`tag` が今のメールアドレスから作る値と違う。同じメールアドレスで
/// 作り直されたアカウントにも、1 回でログインでき、前の鍵の控えは使わない。
#[test]
fn password_login_to_a_recreated_account_succeeds_at_once() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    let fresh = device.home.account().unwrap().tag;
    device
        .home
        .update_account(|account| {
            account.tag = "0123456789abcdef".into();
            account.account_id = Some("AAAAAAAAAAAAAAAAAAAAAA".into());
            Ok(())
        })
        .unwrap();
    device.login_with_password().unwrap();
    let account = device.home.account().unwrap();
    assert_eq!(account.tag, fresh);
    assert_eq!(account.account_id.as_ref(), Some(&world.account_id));
    assert!(!account.agent.unwrap().stored.contains_key(&made));
}

/// メールアドレスが変わった同じアカウントへのログインが途中で止まっても、やり直せば控えが残る。
#[test]
fn an_interrupted_login_after_an_email_change_keeps_the_record() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    device
        .home
        .update_account(|account| {
            account.email = "before@example.com".into();
            Ok(())
        })
        .unwrap();
    // `account.json` を書いたあと、アカウントの ID を控える前に止まる。
    let session = device.home.dir().join("session.json");
    std::fs::remove_file(&session).unwrap();
    std::fs::create_dir(&session).unwrap();
    device.login_with_password().unwrap_err();
    assert_eq!(device.home.account().unwrap().email, EMAIL);
    std::fs::remove_dir(&session).unwrap();

    device.login_with_password().unwrap();
    device.read(&made, "api").unwrap();
}

/// サーバ `url` への中継を立て、最初の `GET /account` を送る直前に `run` を呼ぶ。中継の URL を返す。
fn before_account_request(url: &str, run: impl FnOnce() + Send + 'static) -> String {
    relay(url, b"GET /api/v1/account ", run, None)
}

/// サーバ `url` への中継を立て、`request` で始まる最初の要求を送る直前に `run` を呼ぶ。`replace` が
/// あれば、返事の中の 1 つ目の文字列を、同じ長さの
/// 2 つ目に置き換える。
fn relay(
    url: &str,
    request: &'static [u8],
    run: impl FnOnce() + Send + 'static,
    replace: Option<(String, String)>,
) -> String {
    let hook = std::sync::Mutex::new(Some(run));
    let forward = move |sent: &[u8]| {
        if sent.starts_with(request) {
            if let Some(run) = hook.lock().unwrap().take() {
                run();
            }
        }
        Relayed::Forward
    };
    relay_if(url, forward, replace)
}

/// 中継が、要求をどう扱うか。
#[derive(Clone, Copy)]
enum Relayed {
    Forward,
    /// サーバに送らず、つながりを切る。
    Close,
    /// サーバに送らず、返事もしない。
    Hang,
    /// サーバに送らず、404 を返す。
    NotFound,
}

/// [`relay`] の中継。`forward` が、要求ごとの扱いを決める。
fn relay_if(
    url: &str,
    forward: impl Fn(&[u8]) -> Relayed + Send + Sync + 'static,
    replace: Option<(String, String)>,
) -> String {
    use std::io::{Read as _, Write as _};
    use std::net::{Shutdown, TcpListener, TcpStream};
    let server = url.strip_prefix("http://").unwrap().to_owned();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let forward = std::sync::Arc::new(forward);
    std::thread::spawn(move || {
        for client in listener.incoming() {
            let (mut client, forward) = (client.unwrap(), forward.clone());
            let replace = replace.clone();
            let mut server = TcpStream::connect(&server).unwrap();
            let (mut replies, mut back) =
                (server.try_clone().unwrap(), client.try_clone().unwrap());
            std::thread::spawn(move || {
                let mut buffer = [0; 16 * 1024];
                while let Ok(n @ 1..) = replies.read(&mut buffer) {
                    if let Some((from, to)) = &replace {
                        assert_eq!(from.len(), to.len());
                        let found = buffer[..n]
                            .windows(from.len())
                            .position(|part| part == from.as_bytes());
                        if let Some(at) = found {
                            buffer[at..at + to.len()].copy_from_slice(to.as_bytes());
                        }
                    }
                    if back.write_all(&buffer[..n]).is_err() {
                        break;
                    }
                }
                let _ = back.shutdown(Shutdown::Both);
            });
            std::thread::spawn(move || {
                let mut buffer = [0; 16 * 1024];
                while let Ok(n @ 1..) = client.read(&mut buffer) {
                    match forward(&buffer[..n]) {
                        Relayed::Forward if server.write_all(&buffer[..n]).is_ok() => {}
                        Relayed::Hang => {}
                        Relayed::NotFound => {
                            let reply = b"HTTP/1.1 404 Not Found\r\ncontent-length: 2\r\n\r\n{}";
                            client.write_all(reply).unwrap();
                        }
                        Relayed::Forward | Relayed::Close => break,
                    }
                }
                let _ = server.shutdown(Shutdown::Both);
            });
        }
    });
    format!("http://{address}")
}

/// アカウントを確かめるあいだに、ほかのプロセスが足した控えを失わない。
#[test]
fn password_login_keeps_a_record_added_during_the_account_check() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    let add = device.add_record_later(&made);
    device
        .login_with_password_through(&before_account_request(&world.f.server.url, add))
        .unwrap();
    assert!(device.agent_config().stored.contains_key(&made));
    device.read(&made, "api").unwrap();
    device.write(&dev, "api").unwrap();
}

/// アカウントを確かめるあいだにログアウトしたか、別のアカウントに替わったら、控えを引き継がない。
#[test]
fn password_login_checks_the_record_again_after_the_account_check() {
    for change in [
        (|account| account.logged_out = true) as fn(&mut crate::state::Account),
        |account| account.account_id = Some("AAAAAAAAAAAAAAAAAAAAAA".into()),
    ] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("password");
        let made = device.create_vault("made").unwrap();
        let sealed = device.agent_config().sealed_secret_key;
        let home = device.home.clone();
        let run = move || {
            home.update_account(|account| {
                change(account);
                Ok(())
            })
            .unwrap();
        };
        device
            .login_with_password_through(&before_account_request(&world.f.server.url, run))
            .unwrap();
        let config = device.agent_config();
        assert!(!config.stored.contains_key(&made));
        assert_ne!(config.sealed_secret_key, sealed);
    }
}

/// 控えを引き継いだあとに、サーバが違うアカウントの ID を返したら、控えを捨てずに止める。
#[test]
fn password_login_stops_when_the_account_id_changes_after_the_check() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    let other = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
    device
        .home
        .update_account(|account| {
            account.account_id = Some(other.clone());
            Ok(())
        })
        .unwrap();
    let url = relay(
        &world.f.server.url,
        b"GET /api/v1/account ",
        || (),
        Some((world.account_id.clone(), other.clone())),
    );
    let error = device.login_with_password_through(&url).unwrap_err();
    let text = error.to_string();
    assert!(text.contains("ID が変わりました"), "{error:#}");
    assert!(
        text.contains("`serk login`") && text.contains("サーバの管理者"),
        "{error:#}"
    );
    assert_eq!(device.home.account().unwrap().account_id, Some(other));
    assert!(device.agent_config().stored.contains_key(&made));
}

/// 前のセッションをログアウトするあいだに、ほかのプロセスが足した控えも失わない。
#[test]
fn password_login_keeps_a_record_added_while_ending_the_old_session() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let (later, add) = std::sync::mpsc::channel::<Box<dyn FnOnce() + Send>>();
    let added = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = added.clone();
    let run = move || {
        add.recv().unwrap()();
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
    };
    let url = relay(&world.f.server.url, b"POST /api/v1/auth/logout ", run, None);
    // 預けた鍵は、サーバの URL ごとに分かれるので、鍵を作る前に替える
    device.set_server(&url);
    device.install_setup(&world.pin);
    device.unlock_with_password().unwrap();
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    later
        .send(Box::new(device.add_record_later(&made)))
        .unwrap();
    device.login_with_password_through(&url).unwrap();
    assert!(added.load(std::sync::atomic::Ordering::Relaxed));
    assert!(device.agent_config().stored.contains_key(&made));
    device.read(&made, "api").unwrap();
}

/// ログインしたアカウントを確かめられなければ、端末の設定を変えずに止める。
#[test]
fn a_login_that_cannot_confirm_the_account_changes_nothing() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    let path = device.home.dir().join("account.json");
    let before = std::fs::read(&path).unwrap();
    world.f.server.exec(
        "CREATE TRIGGER lose_session AFTER INSERT ON sessions
         BEGIN DELETE FROM sessions WHERE id = NEW.id; END",
        &[],
    );
    device.login_with_password().unwrap_err();
    assert_eq!(std::fs::read(&path).unwrap(), before);
    world.f.server.exec("DROP TRIGGER lose_session", &[]);
    device.read(&made, "api").unwrap();
    device.write(&made, "after").unwrap();
}

/// 預け直しのあいだに、ほかのプロセスが控えを足したら、上書きせずに止め、やり直しで直る。
#[test]
fn rekey_does_not_overwrite_a_record_added_meanwhile() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let made = device.create_vault("made").unwrap();
    device.write(&made, "api").unwrap();
    let tag = device.home.account().unwrap().tag;
    let add = device.add_record_later(&made);
    world.agent.before(format!("svc store_key {tag}:v:"), add);
    let error = device.unlock_with_password().unwrap_err();
    assert!(world.agent.interrupted());
    assert!(error.to_string().contains("もう一度"), "{error:#}");

    device.read(&made, "api").unwrap();
    device.write(&dev, "api").unwrap();
    device.unlock_with_password().unwrap();
    device.read(&made, "api").unwrap();
}

/// 端末鍵を作り直したあとで保存を止めても、前の控えのまま使え、名前は確かめ直せる。
#[test]
fn a_refused_rekey_after_replacing_the_device_key_leaves_a_usable_device() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let made = device.create_vault("made").unwrap();
    device.edit(&web, Some("renamed"), None).unwrap();
    device.write(&made, "api").unwrap();
    // Secret Key の控えが無いので、預け直しで端末鍵が作り直される。
    let add = device.add_record_later(&made);
    let key = device.device_key_id();
    world.agent.before(format!("svc encrypt {key}"), add);
    device.unlock_with_password().unwrap_err();
    assert!(world.agent.interrupted());

    device.unlock().unwrap();
    device.read(&made, "api").unwrap();
    device.write(&web, "api").unwrap();
    device.edit(&web, None, Some(true)).unwrap();
    device.assert_remembered(&web, "renamed", true);
    device.unlock_with_password().unwrap();
    device.read(&made, "api").unwrap();
}

/// 預け直しのあいだにログアウトしたら、ログアウトの印を戻さない。
#[test]
fn rekey_does_not_undo_a_logout() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let tag = device.home.account().unwrap().tag;
    let home = device.home.clone();
    world
        .agent
        .before(format!("svc store_key {tag}:v:"), move || {
            home.update_account(|account| {
                account.logged_out = true;
                Ok(())
            })
            .unwrap();
        });
    device.unlock_with_password().unwrap_err();
    assert!(device.home.account().unwrap().logged_out);
}

impl Device<'_> {
    /// サービスに残っている、この端末の Vault の鍵の数。
    fn remaining_vault_keys(&self) -> usize {
        let account = self.home.account().unwrap();
        let owner = account.server_account().unwrap();
        let vaults = self.home.load_cache().unwrap().vaults;
        self.world.agent.service.lock();
        let mut link = self.link();
        link.unlock().unwrap();
        vaults
            .values()
            .filter(|vault| {
                let id = crate::keys::vault_key_id(&owner, &account.tag, vault);
                link.check_keys(&[id]).unwrap()
            })
            .count()
    }

    /// 次に Vault の鍵を預ける直前に、ほかのプロセスがログアウトし、`then` を続ける。
    fn log_out_before_deposit(&self, then: impl FnOnce() + Send + 'static) {
        let home = self.home.clone();
        let tag = home.account().unwrap().tag;
        self.world
            .agent
            .before(format!("svc store_key {tag}:v:"), move || {
                home.update_account(|account| {
                    account.logged_out = true;
                    Ok(())
                })
                .unwrap();
                then();
            });
    }
}

/// 預け直しのあいだにログアウトしたら、そのあとに預けた鍵をサービスに残さない。
#[test]
fn rekey_removes_its_keys_after_a_logout() {
    let world = World::new();
    world.create_vault("dev");
    world.create_vault("other");
    let device = world.password_device("password");
    assert_eq!(device.remaining_vault_keys(), 2);
    device.log_out_before_deposit(|| {});
    let removed = notices(|| {
        device.unlock_with_password().unwrap_err();
    });
    assert!(removed.is_empty(), "{removed:?}");
    assert_eq!(device.remaining_vault_keys(), 0);
}

/// 預け直しが途中で断られたときも、ログアウトしていれば鍵を残さない。
#[test]
fn a_rekey_that_fails_after_a_logout_removes_its_keys() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let key = device.device_key_id();
    world.agent.refuse(Some(format!("svc encrypt {key}")));
    device.log_out_before_deposit(|| {});
    device.unlock_with_password().unwrap_err();
    world.agent.refuse(None);
    assert_eq!(device.remaining_vault_keys(), 0);
}

/// ログアウトのあとに鍵を消せなければ、もう一度 `serk logout` を流すよう案内する。
#[test]
fn keys_left_after_a_logout_are_explained() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    world.agent.refuse(Some("svc forget_keys".into()));
    device.log_out_before_deposit(|| {});
    let left = notices(|| {
        device.unlock_with_password().unwrap_err();
    });
    world.agent.refuse(None);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(left[0].contains("serk logout"), "{left:?}");
    assert_eq!(device.remaining_vault_keys(), 1);
}

impl Device<'_> {
    /// サービスに残っている、識別子 `tag` の鍵（端末鍵を含む）。
    fn service_keys(&self, tag: &str) -> Vec<String> {
        let mut ids = self.world.agent.service.key_ids();
        ids.retain(|id| id.starts_with(&format!("{tag}:")));
        ids
    }

    /// 次に Vault の鍵を預ける直前に、ほかのプロセスが `serk purge` でファイルを消し、`then` を続ける。
    fn purge_before_deposit(&self, then: impl FnOnce(&Home) + Send + 'static) -> String {
        let home = self.home.clone();
        let tag = home.account().unwrap().tag;
        self.world
            .agent
            .before(format!("svc store_key {tag}:v:"), move || {
                let (_, failed) = home.purge();
                assert!(failed.is_empty(), "{failed:?}");
                then(&home);
            });
        tag
    }
}

/// 預け直しのあいだに `serk purge` されたら、そのあとに預けた鍵をサービスに残さない（#373）。
#[test]
fn rekey_removes_its_keys_after_a_purge() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let tag = device.purge_before_deposit(|_| {});
    let left = notices(|| {
        device.unlock_with_password().unwrap_err();
    });
    assert!(world.agent.interrupted());
    assert!(left.is_empty(), "{left:?}");
    assert_eq!(device.service_keys(&tag), [""; 0]);
}

/// `serk purge` のあとに鍵を消せなければ、識別子を指定して消す方法を案内する。
#[test]
fn keys_left_after_a_purge_are_explained() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let tag = device.purge_before_deposit(|_| {});
    world.agent.refuse(Some("svc forget_keys".into()));
    let left = notices(|| {
        device.unlock_with_password().unwrap_err();
    });
    world.agent.refuse(None);
    assert_eq!(left.len(), 1, "{left:?}");
    assert!(
        left[0].contains(&format!("`serk agent forget {tag}`")),
        "{left:?}"
    );
    assert!(!device.service_keys(&tag).is_empty());
}

/// `serk purge` のあとに、同じアカウントでログインし直した端末の鍵は消さない。別のアカウントなら、
/// 前のアカウントの鍵だけを消す。
#[test]
fn rekey_after_a_purge_keeps_the_keys_of_a_new_login() {
    for same in [true, false] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("password");
        let mut account = device.home.account().unwrap();
        account.agent.as_mut().unwrap().sealed_secret_key = None;
        if !same {
            account.tag = "0123456789abcdef".into();
        }
        let tag = device.purge_before_deposit(move |home| home.save_account(&account).unwrap());
        device.unlock_with_password().unwrap_err();
        assert!(world.agent.interrupted());
        assert_eq!(!device.service_keys(&tag).is_empty(), same);
    }
}

/// `serk purge` は、鍵を消す前にログアウトの印を保存する。預け直しが、消したあとに預けた鍵に気づける。
#[test]
fn purge_marks_the_logout_before_removing_the_keys() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let home = device.home.clone();
    let marked = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let seen = marked.clone();
    world.agent.before("svc forget_keys".into(), move || {
        let logged_out = home.account().is_ok_and(|account| account.logged_out);
        seen.store(logged_out, std::sync::atomic::Ordering::Relaxed);
    });
    let (ctx, _) = device.ctx(&[]);
    session::purge(&ctx, true).unwrap();
    assert!(world.agent.interrupted());
    assert!(marked.load(std::sync::atomic::Ordering::Relaxed));
}

/// 移行のあいだにログアウトか `serk purge` をされたら、サービスに鍵を残さない（#373）。
#[test]
fn migration_leaves_no_keys_after_a_logout_or_a_purge() {
    for purge in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        world.agent.use_service();
        let tag = device.home.account().unwrap().tag;
        if purge {
            device.purge_before_deposit(|_| {});
        } else {
            device.log_out_before_deposit(|| {});
        }
        let (ctx, _) = device.ctx(&[PASSWORD]);
        session::agent_migrate_from(&ctx, PolicySource::None).unwrap_err();
        assert!(world.agent.interrupted());
        assert_eq!(device.service_keys(&tag), [""; 0]);
    }
}

/// 移行の途中で失敗しても、ログインしたままなら、サービスに預けた鍵を消さない。
#[test]
fn a_failed_migration_without_a_logout_keeps_the_keys() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("user");
    world.agent.use_service();
    let tag = device.home.account().unwrap().tag;
    world.agent.refuse(Some(format!("svc decrypt {tag}:local")));
    let (ctx, _) = device.ctx(&[PASSWORD]);
    session::agent_migrate_from(&ctx, PolicySource::None).unwrap_err();
    world.agent.refuse(None);
    assert!(!device.service_keys(&tag).is_empty());
}

/// ログアウトしていなければ、預け直しに失敗しても、前からある鍵を消さない。
#[test]
fn a_failed_rekey_without_a_logout_keeps_the_keys() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("password");
    let key = device.device_key_id();
    world.agent.refuse(Some(format!("svc encrypt {key}")));
    device.unlock_with_password().unwrap_err();
    world.agent.refuse(None);
    assert_eq!(device.remaining_vault_keys(), 1);
    device.write(&id, "api").unwrap();
}

/// 預け直しの前の確かめは、サービスが登録を否定しても、user モードのエージェントに聞き直さない。
#[test]
fn rekey_checks_forgotten_records_only_in_the_service() {
    let world = World::new();
    let device = world.approval_device("new");
    device.create_vault("first").unwrap();
    device.change_config(|config| config.sealed_by_service = false);
    world.agent.unenroll_at("check_keys");
    let _ = device.unlock_with_password();
    let log = world.agent.log();
    assert!(log.iter().any(|l| l.starts_with("svc check_keys")));
    assert!(!log.iter().any(|l| l.starts_with("user ")), "{log:?}");
}

/// 名前の一覧を封印したあとは、サーバの更新でも控えの保存でも、エージェントを使わない。
#[test]
fn edit_does_not_use_the_agent_after_sealing_the_record() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.edit(&id, Some("renamed"), None).unwrap();
    let last = format!("svc encrypt {}", device.device_key_id());
    assert_eq!(world.agent.log().last(), Some(&last));
    device.assert_remembered(&id, "renamed", false);
}

/// パスワードでの解錠でも、確かめた版より古い名前を受け入れない。
#[test]
fn password_unlock_does_not_accept_older_metadata() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("password");
    let old = world.vault(&id);
    device.edit(&id, Some("renamed"), None).unwrap();
    let before = device.agent_config().stored[&id].clone();
    world.serve_again(&old);
    device.unlock_with_password().unwrap_err();
    assert_eq!(device.agent_config().stored[&id], before);
}

/// ポリシーのある端末でも、WebUI で付けた印を確かめてから、毎回の承認を設定できる。
#[test]
fn applying_marks_checks_the_selected_vault_first() {
    let world = World::new();
    let id = world.create_vault("dev");
    let other = world.create_vault("other");
    let device = world.password_device("password");
    device.prompt_every_time(&other);
    world.edit_in_webui(&id, None, Some(true));
    device
        .without_password(|ctx| session::agent_apply_policy_marks(ctx, std::slice::from_ref(&id)))
        .unwrap();
    device.write(&id, "api").unwrap();
    world.agent.take_approvals();
    device.read(&id, "api").unwrap();
    assert!(!world.agent.take_approvals().is_empty());
}

// ---------------------------------------------------------------------------
// 外すと落ちることを確かめる守り
// ---------------------------------------------------------------------------

/// サービスが途中で「登録されていない」と答えても、user モードのエージェントに切り替えない。
#[test]
fn unlocking_never_falls_back_to_user_mode() {
    for adopted in [true, false] {
        let world = World::new();
        let device = world.approval_device("new");
        device.create_vault("first").unwrap();
        device.change_config(|config| config.sealed_by_service = adopted);
        world.agent.lock();
        world.agent.unenroll_at("unlock");
        device.unlock().unwrap_err();
        let log = world.agent.log();
        assert!(!log.iter().any(|l| l.starts_with("user ")), "{log:?}");
        assert_eq!(device.agent_config().sealed_by_service, adopted);
    }
}

/// サービスに鍵があると確かめるあいだに設定が変わったら、サービスに預けた印を立てない。
#[test]
fn a_config_changed_during_the_check_is_not_adopted() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("first").unwrap();
    device.change_config(|config| config.sealed_by_service = false);
    let home = device.home.clone();
    world.agent.before("svc check_keys".into(), move || {
        home.update_account(|account| {
            // ほかのプロセスが、user モードのエージェントに鍵を預けた。
            let config = account.agent.as_mut().unwrap();
            let mut stored = config.stored[&id].clone();
            stored.public_wrap = None;
            config.stored.insert("user-mode".into(), stored);
            Ok(())
        })
        .unwrap();
    });
    device.unlock().unwrap_err();
    assert!(world.agent.interrupted());
    assert!(!device.agent_config().sealed_by_service);
}

/// 預け直しで `:c:` の控えを残すのは、控えが今の鍵のもので、その鍵がこのサービスにあるときだけ。
#[test]
fn rekey_keeps_only_a_usable_record_of_a_created_vault() {
    let forget = |device: &Device<'_>, id: &str| {
        let account = device.home.account().unwrap();
        let vault = device.home.load_cache().unwrap().vaults[id].clone();
        let key =
            crate::keys::vault_key_id(&account.server_account().unwrap(), &account.tag, &vault);
        assert_eq!(device.link().forget_key_ids(&[key]).unwrap().forgotten, 1);
    };
    let older = |device: &Device<'_>, id: &str| {
        device.change_config(|config| config.stored.get_mut(id).unwrap().generation += 1);
    };
    let user_mode = |device: &Device<'_>, _: &str| {
        device.change_config(|config| config.sealed_by_service = false);
    };
    for change in [&forget as &dyn Fn(&Device<'_>, &str), &older, &user_mode] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("password");
        let id = device.create_vault("made").unwrap();
        change(&device, &id);
        device.unlock_with_password().unwrap();
        assert!(!device.agent_config().stored.contains_key(&id));
    }
}

/// 印から作ったポリシーのままなら、毎回の承認にしていない Vault の名前だけを、解錠で確かめ直す。
#[test]
fn unlocking_uses_the_recorded_policy_to_avoid_approvals() {
    let world = World::new();
    let device = world.approval_device("new");
    let prompted = device.deposit_new_vault("prompted");
    let plain = device.deposit_new_vault("plain");
    world.edit_in_webui(&prompted, None, Some(true));
    device.unlock().unwrap();
    let base = device.home.dir().join("base-policy.json");
    std::fs::write(&base, r#"{"vaults":{}}"#).unwrap();
    device
        .without_password(|ctx| {
            session::agent_set_policy_from_marks(ctx, &base, None, false, false)
        })
        .unwrap();
    world.edit_in_webui(&prompted, Some("prompted-2"), None);
    world.edit_in_webui(&plain, Some("plain-2"), None);

    world.agent.lock();
    world.agent.take_approvals();
    device.unlock().unwrap();
    assert_eq!(world.agent.take_approvals(), ["unlock"]);
    assert_eq!(device.names(&prompted).unwrap(), (None, None));
    device.assert_remembered(&plain, "plain-2", false);
}

/// 名前の一覧を封印するあいだに、ほかのプロセスが控えを足しても消さない。
#[test]
fn confirming_a_name_keeps_a_record_added_meanwhile() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let made = device.create_vault("made").unwrap();
    device.edit(&web, None, Some(false)).unwrap();
    world.edit_in_webui(&web, Some("renamed"), None);
    let other = device.deposit_new_vault("other");
    let vault = world.vault(&other);
    let add = device.add_record_later(&made);
    let key = device.device_key_id();
    let (home, script) = (device.home.clone(), world.agent.script.clone());
    world.agent.before(format!("svc encrypt {key}"), move || {
        add();
        // ほかのプロセスが、別の Vault の名前を同じ一覧に足す。
        let account = home.account().unwrap();
        let link = crate::agent::Link::service(script, None, Default::default());
        crate::keys::AgentKeys::new(
            link,
            account.tag.clone(),
            account.server_account(),
            &account.agent.unwrap(),
        )
        .with_home(home)
        .confirm_metadata(&vault)
        .unwrap()
        .1
        .unwrap();
    });
    device.write(&web, "api").unwrap();
    assert!(world.agent.interrupted());
    assert!(device.agent_config().stored.contains_key(&made));
    device.assert_remembered(&web, "renamed", false);
    device.assert_remembered(&other, "other", false);
}

// ---------------------------------------------------------------------------
// ログアウトと消去の案内
// ---------------------------------------------------------------------------

/// `run` のあいだに利用者へ知らせた文。
fn notices(run: impl FnOnce()) -> Vec<String> {
    session::NOTICES.with(|notices| notices.borrow_mut().clear());
    run();
    session::NOTICES.with(|notices| notices.borrow_mut().split_off(0))
}

/// 控えのある Windows Hello の Vault の ID と、預け直しが要ることを、1 回だけ知らせる。
fn assert_removal_notice(notices: &[String], made: &[&str], others: &[&str]) {
    let about: Vec<_> = notices
        .iter()
        .filter(|text| text.contains("WebUI から保存し直してください"))
        .collect();
    assert_eq!(about.len(), 1, "{notices:?}");
    assert!(about[0].contains("パスワードでは保存できません"));
    assert!(made.iter().all(|id| about[0].contains(id)), "{about:?}");
    assert!(!others.iter().any(|id| about[0].contains(id)), "{about:?}");
}

/// ログアウトは、承認も入力も求めずに終え、戻せない Vault を知らせる。次のパスワードでのログインでは、
/// その Vault を飛ばして、戻し方を知らせる。
#[test]
fn logout_tells_which_vaults_need_a_new_deposit() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("password");
    let first = device.create_vault("first").unwrap();
    let second = device.create_vault("second").unwrap();
    world.agent.take_approvals();
    let requests = world.agent.log().len();

    let told = notices(|| device.without_password(session::logout).unwrap());
    assert_removal_notice(&told, &[&first, &second], &[&dev]);
    assert!(world.agent.take_approvals().is_empty());
    let log = world.agent.log();
    assert!(
        !log[requests..].iter().any(|l| l.contains("decrypt")),
        "{log:?}"
    );
    assert!(device.agent_config().stored.is_empty());

    let told = notices(|| device.login_with_password().unwrap());
    for id in [&first, &second] {
        let guides = told
            .iter()
            .filter(|text| text.contains(&format!("serk agent deposit-vault {id}")))
            .count();
        assert_eq!(guides, 1, "{told:?}");
        device.read(id, "api").unwrap_err();
    }
    assert!(!told.iter().any(|text| text.contains(&dev)), "{told:?}");
    device.write(&dev, "api").unwrap();
}

/// エージェントにつながらなくても、ログアウトを止めずに知らせる。
#[test]
fn logout_is_not_stopped_by_the_agent() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("made").unwrap();
    world.agent.refuse(Some("svc ".into()));
    let told = notices(|| device.without_password(session::logout).unwrap());
    assert_removal_notice(&told, &[&id], &[]);
    assert!(device.home.account().unwrap().logged_out);
}

#[test]
fn purge_tells_which_vaults_need_a_new_deposit() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let id = device.create_vault("made").unwrap();
    let told = notices(|| {
        device
            .without_password(|ctx| session::purge_steps(ctx, true).map(drop))
            .unwrap();
    });
    assert_removal_notice(&told, &[&id], &[&web]);
}

/// Windows Hello で作った Vault が無ければ、何も足さない。
#[test]
fn removal_without_created_vaults_says_nothing() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("password");
    let told = notices(|| device.without_password(session::logout).unwrap());
    assert!(
        !told.iter().any(|text| text.contains("保存し直し")),
        "{told:?}"
    );
    device.login_with_password().unwrap();
    let told = notices(|| {
        device
            .without_password(|ctx| session::purge_steps(ctx, true).map(drop))
            .unwrap();
    });
    assert!(
        !told.iter().any(|text| text.contains("保存し直し")),
        "{told:?}"
    );
}

// ---------------------------------------------------------------------------
// 7. Windows Hello での作成が途中で止まったとき（Vault の ID は常駐サービスが作る）
// ---------------------------------------------------------------------------

impl Device<'_> {
    fn pending_vault(&self) -> String {
        let pending = self.home.pending_vault_creation().unwrap().unwrap();
        let id = pending.vault_id().unwrap().to_owned();
        assert_ne!(pending.request_id, id);
        id
    }

    fn create(&self, name: &str) -> anyhow::Result<()> {
        self.without_password(|ctx| items::vault_create_with_approval(ctx, name, "", false, true))
    }
}

/// サーバに送る前に、サービスが決めた ID を控える。止まったあとは、同じ Vault を確定する。
#[test]
fn stopped_creation_is_resumed_with_the_same_vault() {
    let world = World::new();
    let device = world.approval_device("new");
    world.agent.refuse(Some("svc commit_vault_creation".into()));
    device.create("made").unwrap_err();
    let id = device.pending_vault();
    assert!(world.f.server_state().vaults.contains_key(&id));
    world.agent.refuse(None);
    device.create("made").unwrap();
    assert!(device.home.pending_vault_creation().unwrap().is_none());
    assert_eq!(world.f.server_state().vaults.len(), 1);
    device.write(&id, "api").unwrap();
}

/// サーバに届く前に止まっても、どの Vault かが控えに残る。サービスが下書きを失っていれば、新しい ID で作り直す。
#[test]
fn creation_starts_over_when_the_draft_and_the_vault_are_both_gone() {
    let world = World::new();
    let device = world.approval_device("new");
    world.agent.refuse(Some("svc commit_vault_creation".into()));
    device.create("made").unwrap_err();
    let lost = device.pending_vault();
    world.f.server.exec("DELETE FROM vaults", &[]);
    world.agent.refuse(None);
    world.agent.lock();
    let id = device.create_vault("made").unwrap();
    assert_ne!(id, lost);
    assert!(device.home.pending_vault_creation().unwrap().is_none());
    device.write(&id, "api").unwrap();
}

/// 止まったあとに WebUI で編集された Vault は、案内のとおりに鍵を預ければ使える。
#[test]
fn a_vault_edited_before_the_creation_finished_can_be_deposited_as_guided() {
    let world = World::new();
    let device = world.approval_device("new");
    world.agent.refuse(Some("svc commit_vault_creation".into()));
    device.create("made").unwrap_err();
    let id = device.pending_vault();
    world.agent.refuse(None);
    world.edit_in_webui(&id, Some("renamed"), None);
    let error = device.create("made").unwrap_err().to_string();
    assert!(
        error.contains(&format!("`serk agent deposit-vault {id}`"))
            && !error.contains("ロックを解除"),
        "{error}"
    );
    device.deposit(&id).unwrap();
    device.write(&id, "api").unwrap();
}

/// サーバには Vault があるのにサービスが鍵を失ったら、作り直さず、預け直しを案内する。
#[test]
fn creation_does_not_duplicate_a_vault_whose_key_was_lost() {
    let world = World::new();
    let device = world.approval_device("new");
    world.agent.refuse(Some("svc commit_vault_creation".into()));
    device.create("made").unwrap_err();
    let id = device.pending_vault();
    world.agent.refuse(None);
    world.agent.lock();
    for _ in 0..2 {
        let error = device.create("made").unwrap_err().to_string();
        assert!(
            error.contains(&id) && error.contains("サーバに作成済みです"),
            "{error}"
        );
        assert_eq!(device.pending_vault(), id);
        assert_eq!(world.f.server_state().vaults.len(), 1);
    }
}

/// 前の版の CLI が残した控え（`id` だけを持ち、Vault の ID と同じ）を読める。
#[test]
fn pending_creation_from_the_previous_version_is_read() {
    let draft = serde_json::json!({"id": "v", "account_key_id": "k", "key_id": "r",
        "recipient_generation": 1, "encrypted_metadata": "m", "wrapped_key": "w"});
    let old = serde_json::json!({
        "account": {"origin": "https://example.com", "account_id": "a", "account_tag": "t"},
        "id": "v", "request_digest": "d", "server_generation": null, "draft": draft,
    });
    let pending: crate::state::PendingVaultCreation = serde_json::from_value(old).unwrap();
    assert_eq!((&*pending.request_id, pending.vault_id()), ("v", Some("v")));
}

// ---------------------------------------------------------------------------
// 8. Windows Hello で作った Vault を WebUI から預け直す（`:c:` の預託）
// ---------------------------------------------------------------------------

impl Device<'_> {
    fn forget_vault(&self, id: &str) {
        self.without_password(|ctx| crate::local_transfer::forget_vault(ctx, id))
            .unwrap();
    }

    fn keys_of(&self, id: &str) -> Vec<String> {
        self.link().vault_key_ids(id).unwrap()
    }

    /// 前の版のとおり、`:c:` の控えとして残っている。
    fn assert_created_record(&self, id: &str) {
        let stored = self.agent_config().stored[id].clone();
        assert!(!stored.web_deposited && stored.public_wrap.is_some());
    }
}

/// 鍵を失った Vault を預け直すと、CLI で読み書きできる。
#[test]
fn created_vault_can_be_deposited_again_from_the_webui() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();
    // 鍵を持ったまま預け直しても、控えは変わらない
    device.deposit(&id).unwrap();
    device.assert_created_record(&id);
    device.assert_readable(&id, "before");

    device.forget_vault(&id);
    assert!(device.keys_of(&id).is_empty());
    device.read(&id, "before").unwrap_err();
    device.deposit(&id).unwrap();
    device.assert_created_record(&id);
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();
    device.assert_remembered(&id, "made", false);
}

/// 作成の途中で鍵を失った Vault も、預け直すと、作成の控えが片付く。
#[test]
fn deposit_finishes_a_creation_whose_key_was_lost() {
    let world = World::new();
    let device = world.approval_device("new");
    world.agent.refuse(Some("svc commit_vault_creation".into()));
    device.create("made").unwrap_err();
    let id = device.pending_vault();
    world.agent.refuse(None);
    world.agent.lock();
    device.create("made").unwrap_err();
    device.deposit(&id).unwrap();
    device.create("made").unwrap();
    assert!(device.home.pending_vault_creation().unwrap().is_none());
    assert_eq!(world.f.server_state().vaults.len(), 1);
    device.write(&id, "api").unwrap();
}

/// 違う鍵が残っていれば預け直しを断り、消すと預けられる。消すのは、ほかの識別子で預けた鍵も含む。
#[test]
fn leftover_keys_are_removed_before_depositing_again() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = world.create_vault("web");
    let other = world.create_vault("other");
    device.deposit(&other).unwrap();
    let wrong = serk_core::generate_vault_key().unwrap();
    device.deposit_key(&id, &wrong).unwrap();
    let error = format!("{:#}", device.deposit(&id).unwrap_err());
    assert!(
        error.contains(&format!("`serk agent forget --vault {id}`")),
        "{error}"
    );

    let vault = world.vault(&id);
    let foreign = serk_core::local_transfer::vault_key_id(
        &world.f.home.account().unwrap().server_account().unwrap(),
        "aabbccddeeff",
        &id,
        vault.generation,
        vault.key_epoch,
    );
    let stored = world.agent.service.cli(&serde_json::json!({
        "v": 2, "cmd": "store_key", "key_id": foreign, "vault_id": id,
        "material": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "persist": true,
    }));
    assert_eq!(stored["ok"], true, "{stored}");
    assert_eq!(device.keys_of(&id).len(), 2);
    device.forget_vault(&id);
    assert!(device.keys_of(&id).is_empty());
    assert!(!device.agent_config().stored.contains_key(&id));
    device.deposit(&id).unwrap();
    device.write(&id, "api").unwrap();
    // ほかの Vault の鍵は残る
    device.write(&other, "api").unwrap();
}

/// 別の端末のサービスが署名した Vault も預けられ、CLI で使える。
#[test]
fn vault_created_on_another_device_can_be_deposited_for_the_cli() {
    use serk_core::account_encryption::{
        AccountEncryptionBinding, PublicVaultKeyBinding, wrap_vault_key,
    };
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    let signer = serk_core::creator::CreatorSigningKey::generate().unwrap();
    advance_registry(&device, &[], |signers| {
        signers.push(CreatorSigner {
            signer_id: signer.signer_id(),
            service_id: "1".repeat(32),
            public_key: signer.public_key(),
            revoked: false,
        });
    });
    // 新しい一覧の確認値を、サービスにも登録し直す
    let pin = world.f.home.creator_pin().unwrap().unwrap();
    device.install_setup(&pin);

    let recipient = session::with_api(&world.f.home, &world.f.account, |api| {
        api.account_encryption()
    })
    .unwrap()
    .key
    .unwrap();
    let id = items::new_id().unwrap();
    let binding = PublicVaultKeyBinding {
        recipient: AccountEncryptionBinding {
            account_id: &world.account_id,
            key_id: &recipient.key_id,
            generation: recipient.generation,
        },
        vault_id: &id,
        key_epoch: 1,
    };
    let key = serk_core::generate_vault_key().unwrap();
    let public = base64::Engine::decode(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD,
        &recipient.public_key,
    )
    .unwrap();
    let wrapped = wrap_vault_key(&public.try_into().unwrap(), &key, &binding).unwrap();
    let metadata = VaultMetadata {
        name: "elsewhere".into(),
        description: String::new(),
        sensitive: false,
        extra: Default::default(),
    };
    let draft = serk_core::vault_creation::CreatedVault {
        id: id.clone(),
        account_key_id: world.keys.account_key_id.clone(),
        key_id: recipient.key_id.clone(),
        recipient_generation: recipient.generation,
        encrypted_metadata: serk_core::encrypt_vault_metadata(&key, &id, &metadata)
            .unwrap()
            .to_string(),
        wrapped_key: signer
            .sign_vault_wrap(
                &signer.signer_id(),
                &world.keys.account_key_id,
                &binding,
                &wrapped,
            )
            .unwrap(),
    };
    session::with_api(&world.f.home, &world.f.account, |api| {
        api.create_signed_vault(&draft)
    })
    .unwrap();

    device.deposit(&id).unwrap();
    device.assert_created_record(&id);
    device.write(&id, "api").unwrap();
    device.assert_readable(&id, "api");
    device.write(&web, "api").unwrap();
}

/// 偽のペアリングで別の識別子に鍵を置かれても、やり直したあとの預託は通り、CLI で使える。残った鍵は、
/// 案内する識別子で消せる。
#[test]
fn keys_left_by_a_fake_pairing_do_not_block_a_genuine_deposit() {
    const FAKE: &str = "aabbccddeeff";
    let world = World::new();
    let mut device = world.approval_device("new");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();
    device.forget_vault(&id);
    world.agent.service.remove_key_records();

    // 別の識別子でペアリングして登録し、違う鍵を預ける
    let account = device.home.account().unwrap();
    let fake = PairingKey::generate().unwrap();
    let mut link = device.link().pin_service_mode();
    link.local_pair(&world.origin(), &world.account_id, FAKE, &fake, false)
        .unwrap();
    device.install_setup_for(FAKE, &world.pin);
    let vault = world.vault(&id);
    let scope = Scope {
        origin: world.origin(),
        account_id: world.account_id.clone(),
        account_key_id: world.keys.account_key_id.clone(),
        subject: Subject::CreatedVaultKey {
            vault_id: id.clone(),
            generation: vault.generation as u64,
            key_epoch: vault.key_epoch as u64,
            recipient_key_id: vault.wrapping.recipient_key_id.clone().unwrap(),
            recipient_generation: vault.wrapping.recipient_key_generation.unwrap(),
            signer_id: world.agent_signer(),
            wrapped_key_sha256: wrapped_key_digest(&vault.wrapped_key),
            extension: true,
        },
    };
    let offer = link.begin_local_vault_deposit(&scope, FAKE).unwrap();
    let wrong = serk_core::generate_vault_key().unwrap();
    let payload = CreatedVaultDeposit::new(&wrong, vault.wrapped_key.clone(), world.pin.clone());
    let now = crate::api::now_ms() as u64;
    let reply = offer
        .respond(&fake, &scope, now, &payload.to_vec().unwrap())
        .unwrap();
    link.local_transfer_finish(&reply).unwrap();
    let planted = link
        .local_transfer_commit(&offer.request.request_id)
        .unwrap();
    assert_eq!(planted.recorded, Some(true));

    device.replace_pairing();
    device.deposit(&id).unwrap();
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();
    assert_eq!(device.keys_of(&id).len(), 2);

    device
        .without_password(|ctx| session::agent_forget(ctx, Some(FAKE), false))
        .unwrap();
    let left = device.keys_of(&id);
    assert!(
        left.len() == 1 && left[0].starts_with(&account.tag),
        "{left:?}"
    );
    device.deposit(&id).unwrap();
    device.assert_readable(&id, "after");
}

/// 自分の識別子に偽の鍵が残ったら、案内どおりにその Vault の鍵を消すと戻る。`serk logout` からやり直しても戻る。
#[test]
fn a_fake_key_under_the_own_tag_can_be_removed() {
    let world = World::new();
    let mut device = world.approval_device("new");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "before").unwrap();
    device.forget_vault(&id);
    world.agent.service.remove_key_records();
    let wrong = serk_core::generate_vault_key().unwrap();
    device.deposit_key(&id, &wrong).unwrap();
    device.replace_pairing();
    let error = format!("{:#}", device.deposit(&id).unwrap_err());
    assert!(
        error.contains(&format!("`serk agent forget --vault {id}`")),
        "{error}"
    );

    device.forget_vault(&id);
    device.deposit(&id).unwrap();
    device.assert_readable(&id, "before");
    device.write(&id, "after").unwrap();

    device.forget_vault(&id);
    world.agent.service.remove_key_records();
    device.deposit_key(&id, &wrong).unwrap();
    device.replace_pairing();
    device.deposit(&id).unwrap_err();
    device.without_password(session::logout).unwrap();
    let tag = device.home.account().unwrap().tag;
    device.log_in("new");
    assert_eq!(device.home.account().unwrap().tag, tag);
    device.link().unlock().unwrap();
    assert!(device.keys_of(&id).is_empty());
    device.deposit(&id).unwrap();
    device.assert_readable(&id, "after");
    device.write(&id, "again").unwrap();
}

// ---------------------------------------------------------------------------
// 預けた鍵の入れ替わり（#374）
// ---------------------------------------------------------------------------

impl Device<'_> {
    /// 同じユーザーのコードが、預けた鍵を消して、同じ ID で違う鍵を置く。`:w:` と `:c:` には、偽の
    /// ペアリングの承認が要る。
    fn swap_key(&self, id: &str) {
        let world = self.world;
        let wrong = serk_core::generate_vault_key().unwrap();
        let ids = self.keys_of(id);
        assert_eq!(ids.len(), 1, "{ids:?}");
        let mut link = self.link().pin_service_mode();
        assert_eq!(link.forget_key_ids(&ids).unwrap().forgotten, 1);
        if ids[0].contains(":v:") {
            link.store_key(&ids[0], id, &wrong, true).unwrap();
        } else {
            let config = self.agent_config();
            world.agent.service.remove_key_records();
            self.deposit_key(id, &wrong).unwrap();
            // CLI で預けたときに変わった控えを戻す（同じユーザーのコードは、CLI を使わない）。
            self.change_config(|current| *current = config);
        }
        assert_eq!(self.keys_of(id), ids);
    }

    fn edit_item(&self, id: &str, title: &str) -> anyhow::Result<()> {
        let options = EditOptions {
            fields: vec![],
            generate: vec![],
            remove: vec![],
            title: None,
            kind: None,
            tags: Some(vec!["edited-tag".to_owned()]),
        };
        self.without_password(|ctx| items::item_edit(ctx, Some(id), title, &options))
    }

    /// 案内のとおりに鍵を消して預け直す。
    fn repair_key(&mut self, id: &str, error: &anyhow::Error) {
        let error = format!("{error:#}");
        let forget = format!("`serk agent forget --vault {id}`");
        assert!(error.contains(&forget), "{error}");
        let rekey = self.keys_of(id)[0].contains(":v:");
        self.forget_vault(id);
        if rekey {
            assert!(error.contains("`serk unlock --rekey`"), "{error}");
            self.unlock_with_password().unwrap();
        } else {
            let deposit = format!("`serk agent deposit-vault {id}`");
            assert!(error.contains(&deposit), "{error}");
            assert!(error.contains("`serk agent pair-web --replace`"), "{error}");
            // 偽の登録で預けた記録が残っていると断られるので、登録し直す
            self.replace_pairing();
            self.deposit(id).unwrap();
        }
    }
}

fn count_items(vault: &str) -> String {
    format!(
        "SELECT count(*) FROM items JOIN vaults ON vaults.pk = items.vault_pk WHERE vaults.id = '{vault}'"
    )
}

impl World {
    fn items(&self, vault: &str) -> i64 {
        self.f.server.scalar(&count_items(vault))
    }
}

/// `:v:`・`:w:`・`:c:` の Vault を 1 つずつ持つ端末で、順に試す。
fn for_each_key_kind(run: impl Fn(&World, &mut Device<'_>, &str)) {
    for kind in ["v", "w", "c"] {
        let world = World::new();
        let old = world.create_vault("kept");
        let mut device = if kind == "v" {
            world.password_device("device")
        } else {
            world.approval_device("device")
        };
        let id = match kind {
            "v" => old,
            "w" => device.deposit_new_vault("web"),
            _ => device.create_vault("made").unwrap(),
        };
        assert!(device.keys_of(&id)[0].contains(&format!(":{kind}:")));
        run(&world, &mut device, &id);
    }
}

/// 空の Vault の鍵が入れ替わっていたら、追加を止める。案内のとおりに預け直せば書ける。
#[test]
fn a_swapped_key_does_not_encrypt_a_new_item() {
    for_each_key_kind(|world, device, id| {
        device.swap_key(id);
        let error = device.write(id, "during").unwrap_err();
        assert_eq!(world.items(id), 0);
        device.repair_key(id, &error);
        device.write(id, "after").unwrap();
        device.assert_readable(id, "after");
    });
}

/// アイテムのある Vault では、書き込む前の復号で止まる。そこでも戻し方を案内する。
#[test]
fn a_swapped_key_is_explained_when_the_vault_has_items() {
    for_each_key_kind(|world, device, id| {
        device.write(id, "before").unwrap();
        device.swap_key(id);
        let created = device.write(id, "during").unwrap_err();
        let edited = device.edit_item(id, "before").unwrap_err();
        let revision = device
            .without_password(|ctx| {
                let (_, store) = items::open_store(ctx)?;
                let vault = store.vault(Some(id))?;
                let item = store.cache.items_in(id, false).next().unwrap();
                let envelope = &item.encrypted_payload;
                let read = store.keys().decrypt_revision(&vault, &item.id, 1, envelope);
                read.map(drop)
            })
            .unwrap_err();
        assert_eq!(world.items(id), 1);
        for error in [&created, &edited, &revision] {
            let error = format!("{error:#}");
            assert!(
                error.contains("改ざん")
                    && error.contains("鍵が違うときは、`serk agent forget --vault "),
                "{error}"
            );
        }
        device.repair_key(id, &created);
        device.assert_readable(id, "before");
        device.edit_item(id, "before").unwrap();
        device.write(id, "after").unwrap();
    });
}

/// Vault の名前の変更でも、入れ替わった鍵を使わない。
#[test]
fn a_swapped_key_does_not_encrypt_vault_metadata() {
    for_each_key_kind(|world, device, id| {
        let before = world.vault(id).encrypted_metadata;
        device.swap_key(id);
        let error = device.edit(id, Some("renamed"), None).unwrap_err();
        assert_eq!(world.vault(id).encrypted_metadata, before);
        device.repair_key(id, &error);
        device.edit(id, Some("renamed"), None).unwrap();
    });
}

/// 移動・コピーの移行先の鍵が入れ替わっていたら、1 件も作らず、移行元も消さない。
#[test]
fn a_swapped_key_stops_transfers_into_the_vault() {
    for_each_key_kind(|world, device, id| {
        let from = device.create_vault("from").unwrap();
        device.write(&from, "one").unwrap();
        device.write(&from, "two").unwrap();
        device.swap_key(id);
        for moving in [false, true] {
            let options = crate::transfer::TransferOptions {
                dry_run: false,
                include_trash: false,
            };
            let (ctx, _) = device.ctx(&[]);
            let error = match crate::transfer::vault_transfer(&ctx, &from, id, options, moving) {
                // `:c:` は、移行先の名前を読む所で止まる
                Err(error) => error,
                Ok(summary) => {
                    assert_eq!((summary.copied, summary.trashed), (0, 0));
                    assert_eq!(summary.failed.len(), 1, "{:?}", summary.failed);
                    summary.failure.unwrap()
                }
            };
            let error = format!("{error:#}");
            assert!(error.contains("`serk agent forget --vault "), "{error}");
        }
        assert_eq!(world.items(id), 0);
        device.assert_readable(&from, "one");
    });
}

fn import_plan(titles: &[&str]) -> crate::import::Plan {
    let items: Vec<_> = titles
        .iter()
        .map(|title| serde_json::json!({"type": 2, "name": title, "notes": "x"}))
        .collect();
    let json = serde_json::json!({"encrypted": false, "folders": [], "items": items});
    crate::import::plan(
        json.to_string().as_bytes(),
        crate::import::DefaultMatch::Other,
    )
    .unwrap()
}

/// 取り込みの途中で鍵が入れ替わったら、次の 1 件から止まる。
#[test]
fn a_key_swapped_during_an_import_stops_the_next_item() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("device");
    let key = device.keys_of(&id).remove(0);
    let service = world.agent.service.clone();
    let db = world.f.server.db();
    let query = count_items(&id);
    let count = move || db.scalar(&query);
    let (vault, swapped) = (id.clone(), key.clone());
    // 1 件目が保存されたあとの暗号化の直前に、鍵を消して違う鍵を置く。
    world.agent.before_when(
        format!("svc encrypt {key}"),
        move || count() == 1,
        move || {
            for request in [
                serde_json::json!({"v": 2, "cmd": "forget_keys", "key_ids": [swapped]}),
                serde_json::json!({
                    "v": 2, "cmd": "store_key", "key_id": swapped, "vault_id": vault,
                    "material": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=", "persist": true,
                }),
            ] {
                let reply = service.cli(&request);
                assert_eq!(reply["ok"], true, "{reply}");
            }
        },
    );
    let (ctx, _) = device.ctx(&[]);
    let plan = import_plan(&["one", "two", "three"]);
    let outcome = crate::import::run(&ctx, plan, Some(&id), None).unwrap();
    assert!(world.agent.interrupted());
    assert_eq!(outcome.created, 1);
    assert!(outcome.failure.is_some());
    assert_eq!(world.items(&id), 1);
}

/// 毎回の承認が要る Vault で、書き込みの承認の回数を増やさない。
#[test]
fn checking_the_key_does_not_add_approvals() {
    let world = World::new();
    let id = world.create_vault("dev");
    let from = world.create_vault("from");
    let device = world.password_device("device");
    device.write(&from, "moved").unwrap();
    device.prompt_every_time(&id);
    let count = |run: &dyn Fn(&Ctx) -> anyhow::Result<()>| {
        world.agent.take_approvals();
        device.without_password(run).unwrap();
        world.agent.take_approvals()
    };
    let options = |tag: &str| EditOptions {
        fields: vec![],
        generate: vec![],
        remove: vec![],
        title: None,
        kind: None,
        tags: Some(vec![tag.to_owned()]),
    };
    let created = count(&|ctx| items::item_create(ctx, Some(&id), "api", &options("a")));
    assert_eq!(created, ["encrypt"]);
    let edited = count(&|ctx| items::item_edit(ctx, Some(&id), "api", &options("b")));
    assert_eq!(edited, ["batch_approve", "encrypt", "encrypt"]);
    let copied = count(&|ctx| {
        let options = crate::transfer::TransferOptions {
            dry_run: false,
            include_trash: false,
        };
        let summary = crate::transfer::vault_transfer(ctx, &from, &id, options, false)?;
        assert_eq!(summary.copied, 1);
        Ok(())
    });
    assert_eq!(copied, ["decrypt", "encrypt"]);
    let imported = count(&|ctx| {
        let outcome = crate::import::run(ctx, import_plan(&["x", "y"]), Some(&id), None)?;
        assert_eq!(outcome.created, 2);
        Ok(())
    });
    assert_eq!(imported, ["decrypt", "decrypt", "encrypt", "encrypt"]);
}

/// Vault の鍵の ID に、端末鍵として違う鍵を置いても、確かめを省かせない。
#[test]
fn a_device_key_in_place_of_the_vault_key_is_not_used() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("device");
    let ids = device.keys_of(&id);
    let mut link = device.link().pin_service_mode();
    link.forget_key_ids(&ids).unwrap();
    let wrong = serk_core::generate_vault_key().unwrap();
    // 置けないなら、それでもよい
    let _ = link.store_key(&ids[0], "serk:anything", &wrong, true);
    device.write(&id, "during").unwrap_err();
    device.edit(&id, Some("renamed"), None).unwrap_err();
    assert_eq!(world.items(&id), 0);
}

/// 既知の限界：端末のキャッシュも書き換えられると、確かめに使う値が攻撃者のものになり、止められない
/// （ADR 0011 の残る制約。CLI のファイルとメモリに触れる、同じユーザーのコードは守る範囲の外）。
#[test]
fn a_rewritten_local_cache_is_a_known_limit() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("device");
    let ids = device.keys_of(&id);
    let mut link = device.link().pin_service_mode();
    link.forget_key_ids(&ids).unwrap();
    let wrong = serk_core::generate_vault_key().unwrap();
    link.store_key(&ids[0], &id, &wrong, true).unwrap();
    let mut cache = device.home.load_cache().unwrap();
    let vault = cache.vaults.get_mut(&id).unwrap();
    vault.encrypted_metadata = serk_core::encrypt_vault_metadata(&wrong, &id, &world.metadata(&id))
        .unwrap()
        .to_string();
    device.home.save_cache(&cache).unwrap();
    device.write(&id, "during").unwrap();
    assert_eq!(world.items(&id), 1);
}

/// サービスの無い端末でも、案内のとおりに打てば戻せる。
#[test]
fn a_swapped_key_in_user_mode_can_be_repaired_as_guided() {
    let world = World::new();
    let id = world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("device");
    let account = device.home.account().unwrap();
    let owner = account.server_account().unwrap();
    let key = crate::keys::vault_key_id(&owner, &account.tag, &world.vault(&id));
    let wrong = serk_core::generate_vault_key().unwrap();
    let mut link = device.link();
    assert!(!link.is_service());
    let forgotten = link.forget_key_ids(std::slice::from_ref(&key)).unwrap();
    assert_eq!(forgotten.forgotten, 1);
    link.store_key(&key, &id, &wrong, true).unwrap();

    let error = format!("{:#}", device.write(&id, "during").unwrap_err());
    assert_eq!(world.items(&id), 0);
    assert!(
        error.contains("`serk agent forget --user-mode`")
            && error.contains("`serk unlock --rekey`"),
        "{error}"
    );
    device
        .without_password(|ctx| session::agent_forget(ctx, None, true))
        .unwrap();
    device.unlock_with_password().unwrap();
    device.write(&id, "after").unwrap();
    device.assert_readable(&id, "after");
}

// ---------------------------------------------------------------------------
// 9. 鍵を 1 つだけ預ける道の途中の、ログアウトと `serk purge`（#373）
// ---------------------------------------------------------------------------

impl Device<'_> {
    /// サービスが `cmd` で鍵を保存する直前に、ほかのプロセスが `serk logout` か `serk purge` で鍵を消し終える。
    fn leave_before(&self, cmd: &str, purge: bool) -> String {
        let home = self.home.clone();
        self.world.agent.before(format!("svc {cmd}"), move || {
            if purge {
                home.purge();
            } else {
                home.update_account(|account| {
                    account.logged_out = true;
                    Ok(())
                })
                .unwrap();
            }
        });
        self.home.account().unwrap().tag
    }

    fn log_in_again(&self) {
        self.log_in("new");
        // `serk purge` は、署名鍵の一覧の確認値も消す
        self.home.save_creator_pin(&self.world.pin, true).unwrap();
    }
}

/// Vault の作成の途中で離れたら、鍵を残さない。サーバにできた Vault は、案内のとおりに使えるようになる。
#[test]
fn creation_leaves_no_key_after_a_logout_or_a_purge() {
    for purge in [false, true] {
        let world = World::new();
        let device = world.approval_device("new");
        let tag = device.leave_before("commit_vault_creation", purge);
        let error = format!("{:#}", device.create("made").unwrap_err());
        assert!(world.agent.interrupted());
        assert_eq!(device.service_keys(&tag), [""; 0]);
        let vaults = world.f.server_state().vaults;
        assert_eq!(vaults.len(), 1);
        let id = vaults.keys().next().unwrap();
        assert!(
            error.contains("サーバに作成済みです")
                && error.contains(&format!("`serk agent deposit-vault {id}`")),
            "{error}"
        );

        device.log_in_again();
        assert_eq!(device.home.account().unwrap().tag, tag);
        device.deposit(id).unwrap();
        device.write(id, "api").unwrap();
        if !purge {
            // 保留の控えも、同じ名前で作り直すと片付く
            device.create("made").unwrap();
            assert!(device.home.pending_vault_creation().unwrap().is_none());
        }
        assert_eq!(world.f.server_state().vaults.len(), 1);
    }
}

/// WebUI からの預託の途中で離れたら、鍵を残さない。ログインし直せば預けられる。
#[test]
fn a_deposit_leaves_no_key_after_a_logout_or_a_purge() {
    for purge in [false, true] {
        let world = World::new();
        let id = world.create_vault("web");
        let device = world.approval_device("new");
        let tag = device.leave_before("local_transfer_commit", purge);
        device.deposit(&id).unwrap_err();
        assert!(world.agent.interrupted());
        assert_eq!(device.service_keys(&tag), [""; 0]);
        device.log_in_again();
        device.deposit(&id).unwrap();
        device.write(&id, "api").unwrap();
    }
}

// ---------------------------------------------------------------------------
// 10. 鍵を預ける前に、アカウントの ID を確かめる（#368）
// ---------------------------------------------------------------------------

impl Device<'_> {
    fn migrate_to_service(&self) -> anyhow::Result<()> {
        session::agent_migrate_from(&self.ctx(&[PASSWORD]).0, PolicySource::None)
    }

    fn set_server(&self, url: &str) {
        self.home
            .update_account(|account| {
                account.server = url.into();
                Ok(())
            })
            .unwrap();
    }

    /// `run` のあいだに、エージェントが受けた `store_key` の要求。
    fn stored_during<T>(&self, run: impl FnOnce() -> T) -> (T, Vec<String>) {
        let before = self.world.agent.log().len();
        let result = run();
        let mut log = self.world.agent.log().split_off(before);
        log.retain(|line| line.contains(" store_key "));
        (result, log)
    }

    /// 同期せずに、パスワードで鍵を預け直す。
    fn rekey_without_sync(&self) -> anyhow::Result<()> {
        let sk = self.world.f.sk_text();
        let (mut ctx, _) = self.ctx(&[PASSWORD, &sk]);
        ctx.no_sync = true;
        session::unlock(&ctx, 60, true)
    }
}

impl World {
    /// `GET /account` だけを `how` で扱うサーバの URL。
    fn with_account_request(&self, how: Relayed) -> String {
        let forward = move |sent: &[u8]| {
            if sent.starts_with(b"GET /api/v1/account ") {
                how
            } else {
                Relayed::Forward
            }
        };
        relay_if(&self.f.server.url, forward, None)
    }

    /// 返す値が真のあいだだけ、`GET /account` を `how` で扱うサーバの URL。鍵はサーバの URL ごとに分かれるので、
    /// 預けたときと同じ URL のまま、つながらなくする。
    fn with_account_request_while(
        &self,
        how: Relayed,
    ) -> (String, std::sync::Arc<std::sync::atomic::AtomicBool>) {
        let broken = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = broken.clone();
        let forward = move |sent: &[u8]| {
            let broken = flag.load(std::sync::atomic::Ordering::Relaxed);
            if broken && sent.starts_with(b"GET /api/v1/account ") {
                how
            } else {
                Relayed::Forward
            }
        };
        (relay_if(&self.f.server.url, forward, None), broken)
    }
}

/// アカウントを確かめられなければ、どの道でも鍵を 1 つも預けずに止まる。確かめられれば、やり直しで預ける。
#[test]
fn keys_are_not_deposited_until_the_account_is_confirmed() {
    type Run = fn(&Device<'_>) -> anyhow::Result<()>;
    let cases: [(&str, Run); 4] = [
        ("ロック解除", |device| device.unlock_with_password()),
        ("同期しない解錠", |device| {
            device.rekey_without_sync()
        }),
        ("ログイン", |device| {
            // ログアウトのあとは控えを引き継がないので、鍵を預けるまで ID を照らさない
            device
                .home
                .update_account(|account| {
                    account.logged_out = true;
                    Ok(())
                })
                .unwrap();
            let server = device.home.account()?.server;
            device.login_with_password_through(&server)
        }),
        ("移行", |device| device.migrate_to_service()),
    ];
    for (name, run) in cases {
        let world = World::new();
        let id = world.create_vault("dev");
        if name == "移行" {
            world.agent.use_user_mode();
        }
        let device = world.password_device("device");
        world.agent.use_service();
        device.set_server(&world.with_account_request(Relayed::Close));
        let (result, stored) = device.stored_during(|| run(&device));
        let error = format!("{:#}", result.unwrap_err());
        assert_eq!(stored, [""; 0], "{name}");
        assert!(
            error.contains("アカウントを確認できないので、鍵を保存しませんでした"),
            "{name}: {error}"
        );

        device.set_server(&world.origin());
        let (result, stored) = device.stored_during(|| run(&device));
        result.unwrap();
        assert!(!stored.is_empty(), "{name}");
        device.write(&id, "api").unwrap();
    }
}

/// パスワードで Vault を作ったあとに確かめられなければ、作った Vault の鍵の預け方を案内する。
#[test]
fn a_created_vault_is_not_lost_when_the_account_is_not_confirmed() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    device.set_server(&world.with_account_request(Relayed::Close));
    // 高機密の Vault は、パスワードで作る
    let create = || items::vault_create(&device.ctx(&[PASSWORD]).0, "made", "", true);
    let (result, stored) = device.stored_during(create);
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(stored, [""; 0]);
    assert!(error.contains("`serk unlock`"), "{error}");
    let vaults = world.f.server_state().vaults;
    assert_eq!(vaults.len(), 2);
    let made = vaults.keys().find(|id| world.metadata(id).name == "made");

    device.set_server(&world.origin());
    device.unlock_with_password().unwrap();
    device.write(made.unwrap(), "api").unwrap();
}

/// 同じメールアドレスで作り直されたアカウントには、前の ID のまま鍵を預けない。
#[test]
fn keys_are_not_deposited_with_the_id_of_a_previous_account() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    let set_id = |id: Option<&str>| {
        device
            .home
            .update_account(|account| {
                account.account_id = id.map(str::to_owned);
                Ok(())
            })
            .unwrap();
    };
    set_id(Some("AAAAAAAAAAAAAAAAAAAAAA"));
    let (result, stored) = device.stored_during(|| device.rekey_without_sync());
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(stored, [""; 0]);
    assert!(error.contains("ID が変わりました"), "{error}");

    // 控えが無ければ、控えてから預ける
    set_id(None);
    let (result, stored) = device.stored_during(|| device.rekey_without_sync());
    result.unwrap();
    assert!(!stored.is_empty());
    assert_eq!(
        device.home.account().unwrap().account_id.as_ref(),
        Some(&world.account_id)
    );
}

/// 確かめるあいだに、端末の設定が別のアカウント・サーバに替わるかログアウトしたら、1 つも預けない。
#[test]
fn keys_are_not_deposited_when_the_device_changes_during_the_check() {
    for change in [
        (|account| account.tag = "ffffffffffff".into()) as fn(&mut crate::state::Account),
        |account| account.server = "https://serk.example.com".into(),
        |account| account.logged_out = true,
    ] {
        let world = World::new();
        world.create_vault("dev");
        let device = world.password_device("device");
        let home = device.home.clone();
        let run = move || {
            home.update_account(|account| {
                account.account_id = None;
                change(account);
                Ok(())
            })
            .unwrap();
        };
        device.set_server(&before_account_request(&world.f.server.url, run));
        let (result, stored) = device.stored_during(|| device.rekey_without_sync());
        result.unwrap_err();
        assert_eq!(stored, [""; 0]);
        // 前のアカウントの ID を、替わった設定に控えない
        assert_eq!(device.home.account().unwrap().account_id, None);
    }
}

/// 解錠は済み、預け直しだけが止まったら、長く待たせずに、解錠したことと前の鍵を使えることを知らせる。
#[test]
fn an_unlock_that_cannot_deposit_says_what_still_works() {
    let world = World::new();
    let old = world.create_vault("old");
    let fresh = world.create_vault("fresh");
    let device = world.password_device("device");
    let (url, hang) = world.with_account_request_while(Relayed::Hang);
    device.set_server(&url);
    device.unlock_with_password().unwrap();
    device.write(&old, "api").unwrap();
    // `fresh` の鍵だけが、登録したときから変わった状態にする。
    device.change_config(|config| config.stored.get_mut(&fresh).unwrap().key_epoch += 1);
    device.link().lock().unwrap();
    hang.store(true, std::sync::atomic::Ordering::Relaxed);
    let unlock = || {
        let (mut ctx, _) = device.ctx(&[PASSWORD]);
        ctx.no_sync = true;
        session::unlock(&ctx, 60, false)
    };
    let started = std::time::Instant::now();
    let (result, stored) = device.stored_during(unlock);
    assert!(started.elapsed() < Duration::from_secs(30));
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(stored, [""; 0]);
    assert!(
        error.contains("ロックは解除しました") && error.contains("前に保存した鍵は使えます"),
        "{error}"
    );
    hang.store(false, std::sync::atomic::Ordering::Relaxed);
    device.read(&old, "api").unwrap();
    unlock().unwrap();
    device.write(&fresh, "api").unwrap();
}

/// 確かめに対応していないサーバでは、接続ではなく、サーバの更新を案内する。
#[test]
fn an_old_server_is_told_to_update_before_depositing() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    device.set_server(&world.with_account_request(Relayed::NotFound));
    let (result, stored) = device.stored_during(|| device.rekey_without_sync());
    let error = format!("{:#}", result.unwrap_err());
    assert_eq!(stored, [""; 0]);
    assert!(
        error.contains("サーバの serk を更新してください")
            && !error.contains("接続")
            && !error.contains("serk sync"),
        "{error}"
    );
}

// ---------------------------------------------------------------------------
// サーバを復元したあとの、署名鍵の失効（#390）
// ---------------------------------------------------------------------------

impl World {
    fn registry(&self) -> CreatorRegistry {
        session::with_api(&self.f.home, &self.f.account, |api| api.creator_registry())
            .unwrap()
            .unwrap()
    }

    /// サーバの署名鍵一覧だけを `registry` に置き換える。
    fn serve_registry(&self, registry: &CreatorRegistry) {
        self.f.server.exec(
            &format!(
                "UPDATE creator_registries SET version = {}, registry_json = ?",
                registry.version
            ),
            &[&serde_json::to_string(registry).unwrap()],
        );
    }
}

impl Device<'_> {
    /// 別の端末の署名鍵を登録し、バックアップのあとに失効させる。バックアップの一覧と、その署名鍵の ID を返す。
    fn revoke_after_backup(&self) -> (CreatorRegistry, String) {
        let other = serk_core::creator::CreatorSigningKey::generate().unwrap();
        let id = other.signer_id();
        advance_registry(self, &[], |signers| {
            signers.push(CreatorSigner {
                signer_id: other.signer_id(),
                service_id: "1".repeat(32),
                public_key: other.public_key(),
                revoked: false,
            });
        });
        let backup = self.world.registry();
        advance_registry(self, &[], |signers| {
            signers
                .iter_mut()
                .find(|s| s.signer_id == id)
                .unwrap()
                .revoked = true;
        });
        // 常駐サービスは、失効させたあとの一覧を確認済みにしている。
        self.install_setup(&self.home.creator_pin().unwrap().unwrap());
        (backup, id)
    }

    /// 端末の確認値を消してログインし直し、常駐サービスの控えを取り込む。
    fn take_the_checkpoint_again(&self) -> anyhow::Result<()> {
        let pin = self.home.creator_pin().unwrap();
        std::fs::remove_file(self.home.dir().join("creator-registry-pin.json")).unwrap();
        let result = self.login_with_password();
        assert_eq!(self.home.creator_pin().unwrap(), pin);
        result
    }

    /// `serk account revoke-creator-key` が止まり、サーバの一覧も端末の確認値も変わらない。そのエラーの文を返す。
    fn revocation_error(&self, signer_id: &str) -> String {
        let (registry, pin) = (self.world.registry(), self.home.creator_pin().unwrap());
        let sk = self.world.f.sk_text();
        let (ctx, _) = self.ctx(&[PASSWORD, &sk]);
        let error = crate::account::revoke_creator(&ctx, signer_id, false).unwrap_err();
        assert_eq!(self.world.registry(), registry);
        assert_eq!(self.home.creator_pin().unwrap(), pin);
        format!("{error:#}")
    }
}

const AFTER_RESTORE: &str = "「サーバを復元したあとに失効し直す」";

const RESTORE_COMMAND: &str = "`serk account restore-vault-creators`";

/// サーバを復元したあとの失効は、止まった理由と、一覧を戻すコマンドを示す。Windows Hello で作った Vault だけでも同じ。
#[test]
fn a_revocation_stopped_after_a_restore_shows_the_guide() {
    for only_created in [false, true] {
        let world = World::new();
        let device = if only_created {
            let device = world.approval_device("device");
            device.create_vault("made").unwrap();
            device
        } else {
            world.create_vault("dev");
            world.password_device("device")
        };
        let (backup, id) = device.revoke_after_backup();
        world.serve_registry(&backup);
        assert_eq!(device.take_the_checkpoint_again().is_err(), only_created);

        let error = device.revocation_error(&id);
        assert!(
            error.contains("バージョン 2")
                && error.contains("バージョン 3")
                && error.contains("サーバを復元した場合は"),
            "{error}"
        );
        assert!(error.contains("署名鍵を失効していません"), "{error}");
        assert!(error.contains(RESTORE_COMMAND), "{error}");
        assert!(!error.contains("復号に失敗しました"), "{error}");
    }
    // 一覧の写しが無い端末に案内する節が、手順書にある。
    let guide = include_str!("../../../../../docs/agents/creator-key-revocation.md");
    let heading = AFTER_RESTORE.trim_matches(['「', '」']);
    assert!(guide.lines().any(|line| line == format!("## {heading}")));
}

/// 改ざんされた一覧は、復元の案内を出さない。復元のあとに別の変更をして、版だけが同じになった一覧は出す。
#[test]
fn a_broken_registry_is_not_explained_as_a_restore() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    let (backup, id) = device.revoke_after_backup();
    let current = world.registry();

    let mut forged = backup.clone();
    forged.signers.retain(|s| s.signer_id == id);
    let mut same_version = current.clone();
    for signer in &mut same_version.signers {
        signer.revoked = false;
    }
    same_version.authenticate(&world.keys.account_key).unwrap();
    let mut newer = current.clone();
    newer.version += 1;
    world.serve_registry(&same_version);
    let error = device.revocation_error(&id);
    assert!(
        error.contains("一致しません") && error.contains(RESTORE_COMMAND),
        "{error}"
    );
    for registry in [forged, newer] {
        world.serve_registry(&registry);
        let error = device.revocation_error(&id);
        assert!(
            error.contains("復号に失敗しました") && !error.contains("復元"),
            "{error}"
        );
    }
}

// ---------------------------------------------------------------------------
// 署名鍵一覧の写し（#390）
// ---------------------------------------------------------------------------

const COPY: &str = "creator-registry.json";

impl Device<'_> {
    fn copy(&self) -> Option<CreatorRegistry> {
        let pin = self.home.creator_pin().unwrap().unwrap();
        self.home.creator_registry_copy(&pin)
    }

    fn try_sync(&self) -> anyhow::Result<()> {
        session::sync_now(&self.home, &self.home.account()?).map(drop)
    }
}

/// 確認値だけを受け取った端末も、次の同期で写しを残す。公開鍵ラップの Vault が無くても同じ。所有者だけが
/// 読め、`serk purge` で消える。
#[test]
fn a_sync_keeps_a_copy_of_the_registry() {
    use std::os::unix::fs::PermissionsExt as _;
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    device.revoke_after_backup();
    let path = device.home.dir().join(COPY);
    std::fs::remove_file(&path).unwrap();
    assert_eq!(device.copy(), None);
    device.try_sync().unwrap();
    assert_eq!(device.copy(), Some(world.registry()));
    let mode = std::fs::metadata(&path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(device.home.purge().0.contains(&COPY));
    assert!(!path.exists());
}

/// サーバが古い一覧に戻っても、同期もログインも写しを置き換えない。
#[test]
fn an_older_registry_does_not_replace_the_copy() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let copy = device.copy();
    assert!(copy.is_some());
    world.serve_registry(&backup);
    device.try_sync().unwrap();
    device.login_with_password().unwrap();
    assert_eq!(device.copy(), copy);
}

/// 写しを保存できなくても、読めなくても、同期とログインは止まらない。
#[test]
fn a_copy_that_cannot_be_saved_does_not_stop_the_sync() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("device");
    device.revoke_after_backup();
    let path = device.home.dir().join(COPY);
    let _ = std::fs::remove_file(&path);
    // フォルダがあると、一時ファイルからの置き換えが失敗する。
    std::fs::create_dir(&path).unwrap();
    device.try_sync().unwrap();
    device.login_with_password().unwrap();
    assert_eq!(device.copy(), None);
    std::fs::remove_dir(&path).unwrap();
    std::fs::write(&path, "{broken").unwrap();
    device.try_sync().unwrap();
    assert_eq!(device.copy(), Some(world.registry()));
}
