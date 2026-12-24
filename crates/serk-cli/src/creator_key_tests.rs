//! 公開鍵ラップの Vault と、署名鍵の失効（ADR 0020）の通しのテスト。
//!
//! Vault は、Windows 常駐サービスの代わりにテストの署名鍵で作り、`SERK_PUBLIC_VAULT_WRAP` を有効にした
//! 実際のサーバ（インメモリ DB）の作成 API に送る。

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serk_core::account_encryption::{
    AccountEncryptionBinding, PublicVaultKeyBinding, wrap_vault_key,
};
use serk_core::creator::{CreatorRegistry, CreatorSigner, CreatorSigningKey};
use serk_server::config::Argon2Cost;

use crate::items::{self, EditOptions};
use crate::session::{self, Ctx};
use crate::state::Mode;
use crate::testing::{FakeAgent, Fixture, PASSWORD, Scripted, V2Keys};
use crate::{account, keyring};

const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};

/// 対称ラップの Vault `legacy` と、公開鍵ラップの Vault `public`（アイテム `api` つき）を持つ端末。
struct Public {
    f: Fixture,
    keys: V2Keys,
    creator: CreatorSigningKey,
    id: String,
}

fn no_edit() -> EditOptions {
    EditOptions {
        fields: vec![],
        generate: vec![],
        remove: vec![],
        title: None,
        kind: None,
        tags: None,
    }
}

fn tagged(tag: &str) -> EditOptions {
    EditOptions {
        tags: Some(vec![tag.to_owned()]),
        ..no_edit()
    }
}

impl Public {
    fn new() -> Option<Self> {
        if keyring::keyring_unavailable() {
            return None;
        }
        let mut f = Fixture::new(Mode::Keyring);
        f.create_vault("legacy");
        f.enable_key_hierarchy_v2(TARGET);
        let keys = f.switch_to_v2(TARGET);
        f.unlock_keyring();
        let mut this = Self {
            f,
            keys,
            creator: CreatorSigningKey::generate().unwrap(),
            id: String::new(),
        };
        this.restart(true);
        // 解錠のときに、受取先の公開鍵を登録する。
        this.unlock();
        let account = this.f.home.account().unwrap();
        let mut registry = CreatorRegistry {
            account_id: account.account_id.clone().unwrap(),
            account_key_id: this.keys.account_key_id.clone(),
            version: 1,
            signers: vec![CreatorSigner {
                signer_id: this.creator.signer_id(),
                service_id: serk_core::generate_key_id().unwrap(),
                public_key: this.creator.public_key(),
                revoked: false,
            }],
            mac: String::new(),
        };
        let pin = registry.authenticate(&this.keys.account_key).unwrap();
        let auth = this.auth();
        session::with_api(&this.f.home, &account, |api| {
            api.put_creator_registry(&registry, &auth, &[])
        })
        .unwrap();
        this.f.home.save_creator_pin(&pin, true).unwrap();
        this.id = this.create_public("public").unwrap();
        items::item_create(&this.ctx(&[]), Some("public"), "api", &tagged("first")).unwrap();
        Some(this)
    }

    /// 公開鍵ラップの作成の設定を変えて、サーバを起動し直す。
    fn restart(&mut self, public_vault_wrap: bool) {
        let mut settings = serk_server::config::Settings::for_tests();
        settings.kdf_target = Some(TARGET);
        settings.key_hierarchy_v2 = true;
        settings.public_vault_wrap = public_vault_wrap;
        self.f.server.restart_with(settings);
        let mut account = self.f.home.account().unwrap();
        account.server = self.f.server.url.clone();
        self.f.home.save_account(&account).unwrap();
        self.f.account = account;
    }

    fn ctx(&self, answers: &[&str]) -> Ctx {
        self.f.ctx(Scripted::new(answers))
    }

    fn unlock(&self) {
        session::unlock(&self.ctx(&[PASSWORD]), 300, false).unwrap();
    }

    fn auth(&self) -> zeroize::Zeroizing<String> {
        let account = self.f.home.account().unwrap();
        let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &self.f.sk);
        session::auth_key_b64(&first.unwrap()).unwrap()
    }

    /// テストの署名鍵で公開鍵ラップの Vault を作る。
    fn create_public(&self, name: &str) -> anyhow::Result<String> {
        let account = self.f.home.account().unwrap();
        let state = session::with_api(&self.f.home, &account, |api| api.account_encryption())?;
        let recipient = state.key.unwrap();
        let id = format!("v{}", &serk_core::generate_key_id().unwrap()[..12]);
        let id = id.replace(['-', '_'], "0");
        let key = serk_core::generate_vault_key().unwrap();
        let binding = PublicVaultKeyBinding {
            recipient: AccountEncryptionBinding {
                account_id: &state.account_id,
                key_id: &recipient.key_id,
                generation: recipient.generation,
            },
            vault_id: &id,
            key_epoch: 1,
        };
        let public_key = URL_SAFE_NO_PAD
            .decode(&recipient.public_key)
            .unwrap()
            .try_into()
            .unwrap();
        let wrapped = wrap_vault_key(&public_key, &key, &binding).unwrap();
        let signed = self
            .creator
            .sign_vault_wrap(
                &self.creator.signer_id(),
                &self.keys.account_key_id,
                &binding,
                &wrapped,
            )
            .unwrap();
        let meta = serk_core::VaultMetadata {
            name: name.to_owned(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        };
        let created = serk_core::vault_creation::CreatedVault {
            id: id.clone(),
            account_key_id: self.keys.account_key_id.clone(),
            key_id: recipient.key_id.clone(),
            recipient_generation: recipient.generation,
            encrypted_metadata: serk_core::encrypt_vault_metadata(&key, &id, &meta)
                .unwrap()
                .to_string(),
            wrapped_key: signed,
        };
        session::with_api(&self.f.home, &account, |api| {
            api.create_signed_vault(&created)
        })?;
        session::sync_now(&self.f.home, &account)?;
        Ok(id)
    }

    /// `public` のアイテムのタグを読む。
    fn tags(&self, title: &str) -> anyhow::Result<Vec<String>> {
        let (_, store) = items::open_store(&self.ctx(&[]))?;
        let v = store.vault(Some(&self.id))?;
        Ok(store.item(&v, title, false)?.payload.tags.clone())
    }

    fn revoke(&self, answers: &[&str], force: bool) -> anyhow::Result<()> {
        account::NOTICES.with(|n| n.borrow_mut().clear());
        account::revoke_creator(&self.ctx(answers), &self.creator.signer_id(), force)
    }

    fn registry(&self) -> CreatorRegistry {
        let account = self.f.home.account().unwrap();
        session::with_api(&self.f.home, &account, |api| api.creator_registry())
            .unwrap()
            .unwrap()
    }

    /// 失効していない（一覧の版も進んでいない）。
    fn assert_not_revoked(&self) {
        let registry = self.registry();
        assert_eq!(registry.version, 1);
        assert!(!registry.signers[0].revoked);
        assert_eq!(self.f.home.creator_pin().unwrap().unwrap().version, 1);
    }

    fn assert_revoked(&self) {
        let registry = self.registry();
        assert_eq!(registry.version, 2);
        assert!(registry.signers[0].revoked);
        assert_eq!(self.f.home.creator_pin().unwrap().unwrap().version, 2);
    }

    /// 開けなくなる Vault の名前を警告に出した。
    fn assert_warned(&self) {
        let notices = account::NOTICES.with(|n| n.borrow().join("\n"));
        assert!(
            notices.contains("public") && notices.contains(&self.id),
            "{notices}"
        );
        assert!(!notices.contains("legacy"), "{notices}");
    }

    fn with_passkey(&self) {
        self.f.server.exec(
            "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
             SELECT id, x'01', '{}', 'k', 0 FROM users",
            &[],
        );
    }

    /// 今のセッションを、たった今パスキーで承認した状態にする。
    fn step_up_now(&self) {
        self.f.server.exec(
            "UPDATE sessions SET second_factor_at =
                 CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)",
            &[],
        );
    }

    /// 方式を偽のエージェントに変える。
    fn agent(&mut self) -> FakeAgent {
        self.f.reload();
        self.f.use_fake_agent()
    }
}

/// 承認を待つあいだに `sql` を流す。
fn on_approval_wait(p: &Public, sql: &'static str) {
    let db = p.f.server.db();
    session::PAUSE.with(|pause| *pause.borrow_mut() = Box::new(move |_| db.exec(sql)));
}

const APPROVE: &str = "UPDATE pending_logins SET status = 'approved', last_poll_at = NULL,
     approved_at = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";

#[test]
fn revoke_stops_and_names_the_vaults_that_would_become_unreadable() {
    let Some(p) = Public::new() else { return };
    let err = p.revoke(&[PASSWORD], false).unwrap_err().to_string();
    assert!(err.contains("public") && err.contains(&p.id), "{err}");
    assert!(!err.contains("legacy"), "{err}");
    assert!(err.contains("serk vault rotate-key"), "{err}");
    assert!(err.contains("漏れたときだけ"), "{err}");
    p.assert_not_revoked();
    assert_eq!(p.tags("api").unwrap(), ["first"]);
}

/// ID が違えば、登録済みの署名鍵の ID を示して止まる。
#[test]
fn unknown_signer_lists_the_registered_keys() {
    let Some(p) = Public::new() else { return };
    let err = account::revoke_creator(&p.ctx(&[PASSWORD]), "unknown", true).unwrap_err();
    assert!(err.to_string().contains(&p.creator.signer_id()), "{err:#}");
    p.assert_not_revoked();
}

/// 一覧のコマンドは、登録した端末の名前・日時と、その鍵で作った Vault の数を返す（#281）。
#[test]
fn list_vault_creators_shows_device_time_and_vault_count() {
    let Some(p) = Public::new() else { return };
    let rows = account::creator_signer_rows(&p.ctx(&[])).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].signer_id, p.creator.signer_id());
    // テストのログインは端末の名前を「test」で登録している。
    assert_eq!(rows[0].device_name, "test");
    assert!(rows[0].registered_at.is_some());
    assert!(!rows[0].revoked);
    assert!(rows[0].revoked_at.is_none());
    assert_eq!(rows[0].vault_count, 1);

    // 失効すると状態と失効日時が変わる。
    p.revoke(&[PASSWORD], false).unwrap_err();
    items::vault_rotate_key(&p.ctx(&[PASSWORD]), "public", false).unwrap();
    p.revoke(&[PASSWORD], false).unwrap();
    let rows = account::creator_signer_rows(&p.ctx(&[])).unwrap();
    assert!(rows[0].revoked);
    assert!(rows[0].revoked_at.is_some());
}

/// 確認値があるのにサーバの一覧が消えている（最も極端な巻き戻し）ときは、照合を飛ばさずに止まる
/// （#281 のレビュー R1）。
#[test]
fn list_vault_creators_stops_when_the_registry_is_gone() {
    let Some(p) = Public::new() else { return };
    p.f.server.db().exec("DELETE FROM creator_registries");
    let err = account::creator_signer_rows(&p.ctx(&[]))
        .unwrap_err()
        .to_string();
    assert!(err.contains("署名鍵一覧がサーバにありません"), "{err}");
    assert!(err.contains("restore-vault-creators"), "{err}");
}

/// 端末の名前はサーバの応答なので、制御文字（タブを含む）を落として 1 行に収める（レビュー R7）。
#[test]
fn signer_line_drops_control_characters_in_the_device_name() {
    let signer = crate::api::CreatorSignerInfo {
        signer_id: "a".repeat(32),
        service_id: "b".repeat(32),
        public_key: "c".repeat(43),
        revoked: false,
        device_name: "evil\tname\u{1b}[2J".to_owned(),
        registered_at: None,
        revoked_at: None,
        vault_count: 0,
    };
    assert_eq!(
        account::signer_line(&signer),
        format!("{}\tevilname[2J\t不明\t有効\tVault 0 件", "a".repeat(32))
    );
    // 制御文字だけの名前は「不明」。
    let blank = crate::api::CreatorSignerInfo {
        device_name: " \t\u{7}".to_owned(),
        ..signer
    };
    assert!(account::signer_line(&blank).contains("\t不明\t"));
}

/// 案内のとおりにローテーションすると対称ラップに移り、失効のあとも中身を読める。
#[test]
fn rotated_vault_stays_readable_after_revocation() {
    let Some(p) = Public::new() else { return };
    items::item_edit(&p.ctx(&[]), Some("public"), "api", &tagged("second")).unwrap();
    items::vault_rotate_key(&p.ctx(&[PASSWORD]), "public", false).unwrap();
    let vault = p.f.home.load_cache().unwrap().vaults[&p.id].clone();
    assert!(vault.wrapping.is_symmetric());
    assert_eq!(vault.key_epoch, 2);

    p.revoke(&[PASSWORD], false).unwrap();
    p.assert_revoked();
    p.f.server_state();
    p.unlock();
    assert_eq!(p.tags("api").unwrap(), ["second"]);
    items::item_create(&p.ctx(&[]), Some("public"), "after", &tagged("new")).unwrap();
    assert_eq!(p.tags("after").unwrap(), ["new"]);
    // 失効した鍵では、もう作れない。
    assert!(p.create_public("late").is_err());
}

#[test]
fn forced_revocation_needs_the_password_again_and_closes_the_vault() {
    let Some(p) = Public::new() else { return };
    // 一覧を確かめるための 1 回目の入力だけでは、失効しない。
    for answers in [&[PASSWORD][..], &[PASSWORD, "wrong password"]] {
        p.revoke(answers, true).unwrap_err();
        p.assert_warned();
        p.assert_not_revoked();
    }
    assert_eq!(p.tags("api").unwrap(), ["first"]);

    p.revoke(&[PASSWORD, PASSWORD], true).unwrap();
    p.assert_warned();
    p.assert_revoked();
    p.f.server_state();
    p.unlock();
    assert!(p.tags("api").is_err());
    // 失効した鍵の Vault はローテーションもできない。
    assert!(items::vault_rotate_key(&p.ctx(&[PASSWORD]), "public", false).is_err());
}

/// サーバの step-up の時間の中でも、前のパスキーの承認は使い回さない。
#[test]
fn forced_revocation_needs_a_new_passkey_approval() {
    let Some(p) = Public::new() else { return };
    p.with_passkey();
    p.step_up_now();
    on_approval_wait(&p, "DELETE FROM pending_logins");
    let err = format!("{:#}", p.revoke(&[PASSWORD, PASSWORD], true).unwrap_err());
    assert!(err.contains("承認を完了できなかったため"), "{err}");
    p.assert_warned();
    p.assert_not_revoked();

    // 今のセッションの承認が古くても、新しく承認すれば失効できる。
    p.f.server
        .exec("UPDATE sessions SET second_factor_at = 1", &[]);
    on_approval_wait(&p, APPROVE);
    p.revoke(&[PASSWORD], true).unwrap();
    p.assert_revoked();
}

/// サーバがパスキーの承認を求めずにログインさせたら、承認とみなさない。
#[test]
fn login_without_a_second_factor_is_not_an_approval() {
    let Some(p) = Public::new() else { return };
    let account = p.f.home.account().unwrap();
    let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &p.f.sk).unwrap();
    assert!(session::approve_with_passkey(&p.ctx(&[]), &account, &first).is_err());
}

/// 常駐エージェントの形では、解錠中でもロックし直して Windows Hello の承認を求める。
#[test]
fn forced_revocation_needs_a_new_windows_hello_approval() {
    let Some(mut p) = Public::new() else { return };
    let fake = p.agent();
    // ロックに失敗した、ロックのあとも解錠済みだった（ほかの承認で解錠された）。
    for break_approval in [
        (|fake: &FakeAgent, on| fake.fail("user", "lock", on)) as fn(&FakeAgent, Option<&str>),
        |fake, on| fake.flag("already-unlocked", on.is_some()),
    ] {
        break_approval(&fake, Some("denied"));
        let err = format!("{:#}", p.revoke(&[PASSWORD], true).unwrap_err());
        assert!(err.contains("承認を完了できなかったため"), "{err}");
        p.assert_warned();
        p.assert_not_revoked();
        break_approval(&fake, None);
    }
    fake.clear_log();
    p.revoke(&[PASSWORD], true).unwrap();
    p.assert_revoked();
    let log = fake.log();
    let lock = log.iter().position(|l| l.starts_with("lock")).unwrap();
    assert!(
        log[lock..].iter().any(|l| l.starts_with("unlock")),
        "{log:?}"
    );
}

/// Windows Hello の承認を断ったら失効せず、エージェントがロックされたことを案内する。
#[test]
fn denied_windows_hello_explains_the_locked_agent() {
    let Some(mut p) = Public::new() else { return };
    let fake = p.agent();
    fake.flag("deny-after-lock", true);
    let err = format!("{:#}", p.revoke(&[PASSWORD], true).unwrap_err());
    assert!(
        err.contains("Windows サービスはロックされています"),
        "{err}"
    );
    assert!(err.contains("serk unlock"), "{err}");
    p.assert_not_revoked();
}

impl Public {
    fn active_sessions(&self) -> i64 {
        self.f
            .server
            .scalar("SELECT count(*) FROM sessions WHERE revoked_at IS NULL")
    }

    fn session_id(&self) -> String {
        self.f.home.load_session().unwrap().unwrap().session_id
    }

    fn registry_version(&self) -> i64 {
        self.f
            .server
            .scalar("SELECT version FROM creator_registries")
    }

    /// 承認を待つあいだに `change` を行ってから承認し、ログインし直し（`false`）と `--force` の失効
    /// （`true`）が止まることを確かめる。`check` には、止まったあとの状態を渡す。
    fn changed_while_waiting(
        operations: &[bool],
        change: fn(&crate::state::Home),
        check: fn(&Public, Option<crate::state::Session>),
    ) {
        for &revoke in operations {
            let Some(p) = Public::new() else { return };
            p.with_passkey();
            let home = p.f.home.clone();
            let before = home.load_session().unwrap();
            assert_eq!(p.active_sessions(), 1);
            let db = p.f.server.db();
            let waiting = home.clone();
            session::PAUSE.with(|pause| {
                *pause.borrow_mut() = Box::new(move |_| {
                    change(&waiting);
                    db.exec(APPROVE);
                });
            });
            if revoke {
                p.revoke(&[PASSWORD], true).unwrap_err();
            } else {
                let account = home.account().unwrap();
                let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &p.f.sk);
                session::relogin(&p.ctx(&[]), &account, &first.unwrap()).unwrap_err();
            }
            // 承認は済み、保留中のログインは残っていない。
            assert_eq!(p.f.server.scalar("SELECT count(*) FROM pending_logins"), 0);
            assert_eq!(p.registry_version(), 1);
            check(&p, before);
        }
    }
}

/// 承認を待つあいだにログアウトしたら、新しいセッションを端末にもサーバにも残さない。
#[test]
fn logout_while_waiting_for_approval_is_kept() {
    Public::changed_while_waiting(
        &[false, true],
        |home| {
            let ctx = Ctx {
                home: home.clone(),
                caller: Default::default(),
                no_sync: false,
                prompter: Box::new(Scripted::new(&[])),
            };
            session::logout(&ctx).unwrap();
        },
        |p, _| {
            assert_eq!(p.active_sessions(), 0);
            assert!(p.f.home.load_session().unwrap().is_none());
            assert!(p.f.home.account().unwrap().logged_out);
        },
    );
}

/// 承認を待つあいだに別のセッションに変わったら、それを上書きしない。
#[test]
fn another_session_saved_while_waiting_is_kept() {
    const OTHER: &str = "another-session";
    Public::changed_while_waiting(
        &[false, true],
        |home| {
            let mut other = home.load_session().unwrap().unwrap();
            other.session_id = OTHER.to_owned();
            home.save_session(&other).unwrap();
        },
        |p, _| {
            // サーバに残るのは、待つ前のセッションだけ。
            assert_eq!(p.active_sessions(), 1);
            let now = p.f.home.load_session().unwrap().unwrap();
            assert_eq!(now.session_id, OTHER);
        },
    );
}

/// 新しいセッションを保存できなければ、前のセッションのまま使い続けられる。
#[test]
fn previous_session_survives_a_failed_save() {
    Public::changed_while_waiting(
        &[false],
        |home| {
            // 置き換えの残りのファイルを消す処理を、ディレクトリで失敗させる。
            std::fs::create_dir(home.dir().join(".session.json.serk-tmp-1")).unwrap();
        },
        |p, before| {
            assert_eq!(p.active_sessions(), 1);
            let now = p.f.home.load_session().unwrap().unwrap();
            assert_eq!(now.session_id, before.unwrap().session_id);
            p.assert_not_revoked();
        },
    );
}

/// ログインし直したら、新しいセッションだけを残す。
#[test]
fn relogin_leaves_only_the_new_session() {
    let Some(p) = Public::new() else { return };
    p.with_passkey();
    let before = p.session_id();
    on_approval_wait(&p, APPROVE);
    let account = p.f.home.account().unwrap();
    let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &p.f.sk).unwrap();
    session::relogin(&p.ctx(&[]), &account, &first).unwrap();
    assert_eq!(p.active_sessions(), 1);
    assert_ne!(p.session_id(), before);
}

/// サーバにパスキーの設定が無ければ、復旧コードを聞かずに止まる。
#[test]
fn recovery_code_does_not_replace_the_passkey_approval() {
    let Some(mut p) = Public::new() else { return };
    p.with_passkey();
    let mut settings = serk_server::config::Settings::for_tests();
    settings.kdf_target = Some(TARGET);
    settings.key_hierarchy_v2 = true;
    settings.webauthn = None;
    p.f.server.restart_with(settings);
    let mut account = p.f.home.account().unwrap();
    account.server = p.f.server.url.clone();
    p.f.home.save_account(&account).unwrap();
    let prompter = Scripted::new(&[PASSWORD, "1234-5678-90AB-CDEF"]);
    let ctx = p.f.ctx(prompter.clone());
    let err = account::revoke_creator(&ctx, &p.creator.signer_id(), true).unwrap_err();
    assert!(
        format!("{err:#}").contains("パスキーによる承認を利用できません"),
        "{err:#}"
    );
    assert_eq!(prompter.asked.borrow().len(), 1);
    p.assert_not_revoked();
}

/// 失効済みの鍵を指定して止まっても、確かめた一覧の版は残す。
#[test]
fn already_revoked_key_still_advances_the_checkpoint() {
    let Some(p) = Public::new() else { return };
    let mut registry = p.registry();
    registry.version = 2;
    registry.signers[0].revoked = true;
    registry.authenticate(&p.keys.account_key).unwrap();
    p.f.server.exec(
        "UPDATE creator_registries SET version = 2, registry_json = ?",
        &[&serde_json::to_string(&registry).unwrap()],
    );
    assert_eq!(p.f.home.creator_pin().unwrap().unwrap().version, 1);
    let err = p.revoke(&[PASSWORD], false).unwrap_err();
    assert!(err.to_string().contains("失効済み"), "{err:#}");
    assert_eq!(p.f.home.creator_pin().unwrap().unwrap().version, 2);
}

/// 一覧の更新を断られた理由を、次にすることと一緒に出す。
#[test]
fn registry_update_errors_explain_the_next_step() {
    let error = |status, code: &str| {
        anyhow::Error::new(crate::api::ApiError::Status {
            status,
            code: code.into(),
            current_version: None,
        })
    };
    let text = |status, code, forced| {
        account::registry_update_error(error(status, code), forced).to_string()
    };
    assert!(text(400, "invalid_json", true).contains("サーバを更新してから"));
    assert!(!text(400, "invalid_json", false).contains("サーバを更新してから"));
    assert!(text(409, "creator_key_in_use", false).contains("Vault が作成されました"));
}

/// 失効のために作ったセッションは使い切る。端末のセッションは変わらず、直前の承認も付かない。
#[test]
fn revocation_uses_a_session_of_its_own() {
    let Some(p) = Public::new() else { return };
    p.with_passkey();
    let before = p.session_id();
    on_approval_wait(&p, APPROVE);
    p.revoke(&[PASSWORD], true).unwrap();
    p.assert_revoked();
    assert_eq!(p.session_id(), before);
    assert_eq!(p.active_sessions(), 1);
    assert_eq!(
        p.f.server.scalar(
            "SELECT count(*) FROM sessions WHERE revoked_at IS NULL AND second_factor_at IS NOT NULL"
        ),
        0
    );
}

/// 承認でログインした端末（`serk login --approval`）でも、パスワードとパスキーで失効できる。成功しても
/// 断られても、端末のセッションは制限付きのままにする（ADR 0021）。
#[test]
fn approval_login_device_can_revoke() {
    let Some(p) = Public::new() else { return };
    p.with_passkey();
    p.f.server.exec(
        "UPDATE sessions SET kind = 'cli_approval', login_method = 'cli_approval',
                 login_credential_id = (SELECT id FROM webauthn_credentials)",
        &[],
    );
    p.f.home
        .update_account(|a| {
            a.approval_login = true;
            Ok(())
        })
        .unwrap();
    let before = p.session_id();
    let still_limited = || {
        assert_eq!(p.session_id(), before);
        assert_eq!(p.active_sessions(), 1);
        let account = p.f.home.account().unwrap();
        assert!(account.approval_login);
        let cache = p.f.home.load_cache().unwrap();
        let item = cache.items[&p.id].values().next().unwrap();
        let err = session::with_api(&p.f.home, &account, |api| {
            api.delete_item(&p.id, &item.id, item.version, true)
        })
        .unwrap_err();
        assert_eq!(err.to_string(), session::USE_WEBUI);
    };
    still_limited();

    // CLI ではローテーションできないので、WebUI を案内する。
    let err = p.revoke(&[PASSWORD], false).unwrap_err().to_string();
    assert!(err.contains("先に WebUI で"), "{err}");
    assert!(!err.contains("rotate-key"), "{err}");
    p.assert_not_revoked();
    still_limited();

    // 確認のあとに、同じ署名鍵の Vault が増えた（409）。
    let db = p.f.server.db();
    session::PAUSE.with(|pause| {
        *pause.borrow_mut() = Box::new(move |_| {
            db.exec(
                "UPDATE vaults SET (wrapped_key, recipient_key_id, recipient_key_generation, key_wrap_kind) =
                     (SELECT wrapped_key, recipient_key_id, recipient_key_generation, key_wrap_kind
                      FROM vaults WHERE key_wrap_kind = 'hpke')
                 WHERE key_wrap_kind = 'symmetric'",
            );
            db.exec(APPROVE);
        });
    });
    let err = format!("{:#}", p.revoke(&[PASSWORD], true).unwrap_err());
    assert!(err.contains("確認のあとに"), "{err}");
    p.assert_not_revoked();
    still_limited();

    // 増えた Vault も同期で見えるようにして、失効する。
    p.f.server.exec(
        "UPDATE vaults SET sync_cursor = (SELECT sync_seq + 1 FROM users)",
        &[],
    );
    p.f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    on_approval_wait(&p, APPROVE);
    p.revoke(&[PASSWORD], true).unwrap();
    p.assert_revoked();
    still_limited();
}

/// 同期できなければ、依存する Vault が無いとはみなさない。
#[test]
fn revoke_stops_when_the_vaults_cannot_be_synced() {
    let Some(p) = Public::new() else { return };
    items::vault_rotate_key(&p.ctx(&[PASSWORD]), "public", false).unwrap();
    // 確認済みの鍵の世代より古い Vault を返すサーバ。同期は止まる。
    p.f.server.exec(
        "UPDATE vaults SET key_epoch = 1, sync_cursor = (SELECT sync_seq + 1 FROM users) WHERE id = ?",
        &[&p.id],
    );
    p.f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    for force in [false, true] {
        let err = format!("{:#}", p.revoke(&[PASSWORD, PASSWORD], force).unwrap_err());
        assert!(err.contains("同期できない"), "{err}");
        p.assert_not_revoked();
    }
}

/// 確認値の無い新しい端末では、公開鍵ラップの Vault だけを開かない。確認値を取り込むと開く。
#[test]
fn new_device_without_a_checkpoint_does_not_open_public_vaults() {
    let Some(p) = Public::new() else { return };
    let home = crate::state::Home::new(p.f.dir.path().join("new-device"));
    let ctx = |answers: &[&str]| Ctx {
        home: home.clone(),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(Scripted::new(answers)),
    };
    let args = session::LoginArgs {
        server: p.f.server.url.clone(),
        email: Some(crate::testing::EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 300,
        recovery_code: false,
    };
    session::login(&ctx(&[PASSWORD, &p.f.sk_text()]), args).unwrap();
    assert!(home.creator_pin().unwrap().is_none());
    let read = |vault: &str| {
        let (_, store) = items::open_store(&ctx(&[]))?;
        let v = store.cache.vaults[vault].clone();
        let name = store.vault_label(&v)?;
        let tags = match store.item(&v, "api", false) {
            Ok(item) => item.payload.tags.clone(),
            Err(_) => Vec::new(),
        };
        anyhow::Ok((name, tags))
    };
    let legacy =
        p.f.home
            .load_cache()
            .unwrap()
            .vaults
            .into_keys()
            .find(|id| *id != p.id)
            .unwrap();
    let err = format!("{:#}", read(&p.id).unwrap_err());
    assert!(err.contains("確認済みのバージョンがありません"), "{err}");
    assert_eq!(read(&legacy).unwrap().0, "legacy");
    // 同期で受け取った一覧を、信頼の起点にしない。
    assert!(home.creator_pin().unwrap().is_none());

    let pin = p.f.home.creator_pin().unwrap().unwrap();
    home.save_creator_pin(&pin, true).unwrap();
    assert_eq!(
        read(&p.id).unwrap(),
        ("public".to_owned(), vec!["first".to_owned()])
    );
    let _ = keyring::remove_account(&home, &home.account().unwrap().tag);
}

/// 読み手が拒否した Vault には、アイテムも Vault の名前も書けない。
#[test]
fn rejected_public_vault_refuses_writes() {
    let Some(p) = Public::new() else { return };
    let pin =
        p.f.dir
            .path()
            .join("home")
            .join("creator-registry-pin.json");
    let saved = std::fs::read(&pin).unwrap();
    let wrapped = p.f.home.load_cache().unwrap().vaults[&p.id]
        .wrapped_key
        .clone();
    let rewrap = |wrapped: &str| {
        p.f.server.exec(
            "UPDATE vaults SET wrapped_key = ?, sync_cursor = (SELECT sync_seq + 1 FROM users) WHERE id = ?",
            &[wrapped, &p.id],
        );
        p.f.server
            .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    };
    let refused = || {
        let before =
            p.f.server
                .scalar("SELECT count(*) + sum(revision) FROM items");
        let vaults = p.f.server.scalar("SELECT sum(version) FROM vaults");
        let target = Some(p.id.as_str());
        assert!(items::item_create(&p.ctx(&[]), target, "new", &tagged("x")).is_err());
        assert!(items::item_edit(&p.ctx(&[]), target, "api", &tagged("x")).is_err());
        assert!(items::vault_edit(&p.ctx(&[PASSWORD]), &p.id, Some("renamed"), None).is_err());
        assert!(items::vault_rotate_key(&p.ctx(&[PASSWORD]), &p.id, false).is_err());
        assert_eq!(
            p.f.server
                .scalar("SELECT count(*) + sum(revision) FROM items"),
            before
        );
        assert_eq!(p.f.server.scalar("SELECT sum(version) FROM vaults"), vaults);
    };
    // 確認値が無い。
    std::fs::remove_file(&pin).unwrap();
    refused();
    std::fs::write(&pin, saved).unwrap();
    // 署名が合わない（別の Vault の鍵で作り直したラップに、前の署名を付ける）。
    let other = p.create_public("other").unwrap();
    let other = p.f.home.load_cache().unwrap().vaults[&other]
        .wrapped_key
        .clone();
    rewrap(&other);
    refused();
    rewrap(&wrapped);
    // 対照：条件を満たせば書ける。
    items::item_edit(&p.ctx(&[]), Some("public"), "api", &tagged("second")).unwrap();
    // 失効済み。
    let registry = {
        let mut r = p.registry();
        r.version = 2;
        r.signers[0].revoked = true;
        r.authenticate(&p.keys.account_key).unwrap();
        serde_json::to_string(&r).unwrap()
    };
    p.f.server.exec(
        "UPDATE creator_registries SET version = 2, registry_json = ?",
        &[&registry],
    );
    refused();
}

/// 公開鍵ラップの条件を満たさない Vault を、対称ラップとして開かない。
#[test]
fn rejected_public_wrap_is_not_tried_as_a_symmetric_wrap() {
    let Some(p) = Public::new() else { return };
    let account = p.f.home.account().unwrap();
    let first = session::first_stage(&account.kdf_params().unwrap(), PASSWORD, &p.f.sk).unwrap();
    let masters = crate::masterkdf::Masters::derive(&first, &account).unwrap();
    let vault = p.f.home.load_cache().unwrap().vaults[&p.id].clone();
    let open = |v: &crate::state::CachedVault| {
        crate::keys::open_vault_key_any(Some(&p.f.home), &masters, v)
    };
    let key = open(&vault).unwrap();

    // 今の Account Key で開ける対称ラップを、公開鍵ラップとして返す。
    let mut disguised = vault.clone();
    disguised.wrapped_key =
        serk_core::wrap_vault_key_with_account_key(&p.keys.account_key, &p.id, 1, &key)
            .unwrap()
            .to_string();
    assert!(open(&disguised).is_err());
    // 種別だけ、受取先だけが欠けても、対称ラップとは扱わない。
    for strip in [
        (|w| w.key_wrap_kind = None) as fn(&mut crate::state::VaultWrapping),
        |w| w.key_wrap_kind = Some("symmetric".into()),
        |w| w.recipient_key_id = None,
        |w| w.key_wrap_kind = Some("unknown".into()),
    ] {
        let mut partial = disguised.clone();
        strip(&mut partial.wrapping);
        assert!(open(&partial).is_err(), "{:?}", partial.wrapping);
    }
    // 公開鍵ラップを、対称ラップと偽って返す。
    let mut relabeled = vault;
    relabeled.wrapping = Default::default();
    assert!(open(&relabeled).is_err());
    // 対照：種別も対称なら、同じラップを開ける。
    disguised.wrapping = Default::default();
    assert!(open(&disguised).unwrap() == key);
}

/// 公開鍵ラップの作成を無効に戻しても、既にある Vault は読み書きもローテーションもできる。
#[test]
fn existing_public_vault_works_after_the_server_disables_creation() {
    let Some(mut p) = Public::new() else { return };
    p.restart(false);
    let err = format!("{:#}", p.create_public("blocked").unwrap_err());
    assert!(err.contains("public_vault_wrap_disabled"), "{err}");

    let vault = p.f.server_state().vaults[&p.id].clone();
    assert!(!vault.wrapping.is_symmetric());
    assert_eq!(p.tags("api").unwrap(), ["first"]);
    items::item_edit(&p.ctx(&[]), Some("public"), "api", &tagged("second")).unwrap();
    items::item_create(&p.ctx(&[]), Some("public"), "added", &tagged("new")).unwrap();
    assert_eq!(p.tags("api").unwrap(), ["second"]);
    assert_eq!(p.tags("added").unwrap(), ["new"]);

    items::vault_rotate_key(&p.ctx(&[PASSWORD]), "public", false).unwrap();
    let vault = p.f.server_state().vaults[&p.id].clone();
    assert!(vault.wrapping.is_symmetric());
    assert_eq!(vault.key_epoch, 2);
    assert_eq!(p.tags("api").unwrap(), ["second"]);
    assert_eq!(p.tags("added").unwrap(), ["new"]);
}

// ---------------------------------------------------------------------------
// 復元の前の一覧を戻すときの承認（#390）
// ---------------------------------------------------------------------------

impl Public {
    /// 署名鍵を失効させたあと、サーバの一覧だけを失効の前に戻す。失効させた一覧を返す。
    fn restore_server(&self) -> CreatorRegistry {
        let backup = serde_json::to_string(&self.registry()).unwrap();
        self.revoke(&[PASSWORD, PASSWORD], true).unwrap();
        let revoked = self.registry();
        self.serve(1, &backup);
        revoked
    }

    fn serve(&self, version: u64, json: &str) {
        self.f.server.exec(
            &format!("UPDATE creator_registries SET version = {version}, registry_json = ?"),
            &[json],
        );
    }

    fn restore(&self, answers: &[&str]) -> anyhow::Result<()> {
        account::restore_vault_creators(&self.ctx(answers), &[], true)
    }

    /// サーバの一覧は失効の前のまま、確認値は失効のあとのまま。
    fn assert_not_restored(&self) {
        let registry = self.registry();
        assert_eq!(registry.version, 1);
        assert!(!registry.signers[0].revoked);
        assert_eq!(self.f.home.creator_pin().unwrap().unwrap().version, 2);
    }
}

/// 6・7：`--force` でも、承認されなければ戻さない。マスターパスワードが違っても戻さない。
#[test]
fn a_forced_restore_needs_the_password_again() {
    let Some(p) = Public::new() else { return };
    let revoked = p.restore_server();
    for answers in [
        &["wrong password"][..],
        &[PASSWORD, "y"],
        &[PASSWORD, "y", "wrong password"],
    ] {
        p.restore(answers).unwrap_err();
        p.assert_not_restored();
    }
    p.restore(&[PASSWORD, "y", PASSWORD]).unwrap();
    assert_eq!(p.registry(), revoked);
}

/// パスキーのあるアカウントでは、1 回の承認で最後の版まで戻す。承認しなければ戻さない。
#[test]
fn one_passkey_approval_restores_every_version() {
    let Some(p) = Public::new() else { return };
    let backup = serde_json::to_string(&p.registry()).unwrap();
    p.revoke(&[PASSWORD, PASSWORD], true).unwrap();
    let account = p.f.home.account().unwrap();
    // 版の差を 3 にする。
    let mut last = p.registry();
    for _ in 0..2 {
        last.version += 1;
        let pin = last.authenticate(&p.keys.account_key).unwrap();
        session::with_api(&p.f.home, &account, |api| {
            api.put_creator_registry(&last, &p.auth(), &[])
        })
        .unwrap();
        p.f.home.save_creator_pin(&pin, false).unwrap();
        p.f.home.remember_creator_registry(&last);
    }
    p.serve(1, &backup);
    p.with_passkey();
    on_approval_wait(&p, "DELETE FROM pending_logins");
    p.restore(&[PASSWORD, "y"]).unwrap_err();
    assert_eq!(p.registry().version, 1);
    on_approval_wait(&p, APPROVE);
    p.restore(&[PASSWORD, "y"]).unwrap();
    assert_eq!(p.registry(), last);
}

/// 7：アカウントの鍵の作り直しの途中では戻さない。
#[test]
fn a_restore_waits_for_the_account_key_rotation() {
    let Some(p) = Public::new() else { return };
    p.restore_server();
    // WebUI が作り直しを始めた状態。
    let id = serk_core::generate_key_id().unwrap();
    let key = serk_core::generate_account_key().unwrap();
    let pending = crate::masterkdf::rewrap_account_key(&p.keys.master, &id, &key).unwrap();
    p.f.server.exec(
        "UPDATE users SET pending_account_key_id = ?, pending_wrapped_account_key = ?,
             pending_account_key_generation = 1",
        &[&id, &pending.wrapped_account_key],
    );
    let error = format!("{:#}", p.restore(&[PASSWORD, "y", PASSWORD]).unwrap_err());
    assert!(error.contains("再生成が途中"), "{error}");
    p.assert_not_restored();
}
