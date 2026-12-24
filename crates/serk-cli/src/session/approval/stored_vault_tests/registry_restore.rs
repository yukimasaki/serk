//! サーバを復元したあとに、復元の前の署名鍵一覧を戻す（`serk account restore-vault-creators`、#390）。

use zeroize::Zeroizing;

use super::*;
use crate::account::restore_vault_creators;
use crate::prompt::{PromptError, Prompter};

/// 確認の画面に答える人。`confirm` が `None` なら、制御端末が無い。
struct Person {
    secret_key: String,
    confirm: Option<&'static str>,
    shown: Rc<std::cell::RefCell<String>>,
    /// 確認の画面が出ているあいだに起きること。
    meanwhile: std::cell::RefCell<Option<Box<dyn FnOnce()>>>,
}

impl Prompter for Person {
    fn hidden(&self, prompt: &str) -> Result<Zeroizing<String>, PromptError> {
        Ok(Zeroizing::new(if prompt.contains("Secret Key") {
            self.secret_key.clone()
        } else {
            PASSWORD.to_owned()
        }))
    }
    fn visible(&self, prompt: &str) -> Result<String, PromptError> {
        self.shown.borrow_mut().push_str(prompt);
        if let Some(run) = self.meanwhile.take() {
            run();
        }
        self.confirm.map(str::to_owned).ok_or(PromptError::NoTty)
    }
    fn show_secret(&self, _: &str) -> Result<(), PromptError> {
        panic!("秘密の値を表示しようとした")
    }
}

/// サーバの一覧、端末の確認値と写し、常駐サービスの控え。
type State = (
    CreatorRegistry,
    CreatorRegistryPin,
    Option<CreatorRegistry>,
    CreatorRegistryPin,
);

impl Device<'_> {
    /// `serk account restore-vault-creators` の結果と、確認の画面の文。
    fn restore_while(
        &self,
        confirm: Option<&'static str>,
        revoke: &[String],
        force: bool,
        meanwhile: Option<Box<dyn FnOnce()>>,
    ) -> (anyhow::Result<()>, String) {
        let shown = Rc::<std::cell::RefCell<String>>::default();
        let (mut ctx, _) = self.ctx(&[]);
        ctx.prompter = Box::new(Person {
            secret_key: self.world.f.sk_text().to_string(),
            confirm,
            shown: shown.clone(),
            meanwhile: std::cell::RefCell::new(meanwhile),
        });
        let result = restore_vault_creators(&ctx, revoke, force);
        let shown = shown.borrow().clone();
        (result, shown)
    }

    fn restore(&self) -> anyhow::Result<()> {
        self.restore_while(Some("y"), &[], false, None).0
    }

    fn service_pin(&self) -> CreatorRegistryPin {
        let scope = Scope {
            origin: self.home.account().unwrap().server,
            account_id: self.world.account_id.clone(),
            account_key_id: self.world.keys.account_key_id.clone(),
            subject: Subject::CreatorCheckpoint,
        };
        let mut link = self.link();
        link.creator_checkpoint(&scope, None).unwrap().unwrap()
    }

    fn state(&self) -> State {
        (
            self.world.registry(),
            self.home.creator_pin().unwrap().unwrap(),
            self.copy(),
            self.service_pin(),
        )
    }

    /// 止まり、何も変えない。エラーの文を返す。
    #[track_caller]
    fn refused(&self, confirm: Option<&'static str>, revoke: &[String]) -> String {
        let before = self.state();
        let error = self
            .restore_while(confirm, revoke, false, None)
            .0
            .unwrap_err();
        assert_eq!(self.state(), before, "{error:#}");
        format!("{error:#}")
    }

    /// 別の端末の署名鍵を登録する。その ID を返す。
    fn register_other(&self) -> String {
        let key = serk_core::creator::CreatorSigningKey::generate().unwrap();
        advance_registry(self, &[], |signers| {
            signers.push(CreatorSigner {
                signer_id: key.signer_id(),
                service_id: "1".repeat(32),
                public_key: key.public_key(),
                revoked: false,
            });
        });
        key.signer_id()
    }
}

fn is_revoked(registry: &CreatorRegistry, id: &str) -> bool {
    let found = registry.signers.iter().find(|s| s.signer_id == id);
    found.unwrap().revoked
}

/// 対称ラップの Vault がある端末か、Windows Hello で作った Vault だけの端末。
fn prepared(world: &World, only_created: bool) -> Device<'_> {
    if only_created {
        let device = world.approval_device("device");
        device.create_vault("made").unwrap();
        device
    } else {
        world.create_vault("dev");
        world.password_device("device")
    }
}

/// 復元の前と同じ版・同じ内容に戻る。確認値も常駐サービスの控えも変わらず、止まっていたログインも通る。
/// 版の差が 2 以上でも同じ。
#[test]
fn the_registry_returns_to_the_state_before_the_restore() {
    for (only_created, changes) in [(false, 1), (true, 1), (true, 2)] {
        let world = World::new();
        let device = prepared(&world, only_created);
        let (backup, id) = device.revoke_after_backup();
        for _ in 1..changes {
            device.revoke_after_backup();
        }
        device.try_sync().unwrap();
        let before = device.state();
        assert_eq!(before.0.version - backup.version, changes * 2 - 1);
        world.serve_registry(&backup);
        let login = device.login_with_password();
        assert_eq!(login.is_err(), only_created);
        if let Err(error) = login {
            let error = format!("{error:#}");
            assert!(
                error.contains("サーバを復元した場合は") && error.contains(RESTORE_COMMAND),
                "{error}"
            );
        }

        let (result, shown) = device.restore_while(Some("y"), &[], false, None);
        result.unwrap();
        assert!(shown.contains(&format!("失効 {id}")), "{shown}");
        assert_eq!(device.state(), before);
        assert_eq!(before.3, before.1);
        device.login_with_password().unwrap();
        device.create_vault("after").unwrap();
    }
}

/// アカウントの鍵の作り直しの途中に復元し、続きから確定すると、同じアカウントの鍵の一覧が、版 1 の空から
/// 始まる。この端末の確認値と写しは前の確定のあとのものでも、戻せる（#401）。
#[test]
fn a_registry_started_over_by_a_resumed_rotation_is_restored() {
    for only_created in [false, true] {
        let world = World::new();
        let device = prepared(&world, only_created);
        device.revoke_after_backup();
        device.try_sync().unwrap();
        let before = device.state();
        let mut empty = before.0.clone();
        empty.version = 1;
        empty.signers.clear();
        empty.authenticate(&world.keys.account_key).unwrap();
        world.serve_registry(&empty);
        assert_eq!(device.login_with_password().is_err(), only_created);
        device.restore().unwrap();
        assert_eq!(device.state(), before);
        device.login_with_password().unwrap();
        device.create_vault("after").unwrap();
    }
}

/// 署名鍵を登録しただけでも、ログインが戻る。
#[test]
fn a_registration_after_the_backup_is_restored_too() {
    let world = World::new();
    let device = prepared(&world, true);
    let backup = world.registry();
    device.register_other();
    device.install_setup(&device.home.creator_pin().unwrap().unwrap());
    device.try_sync().unwrap();
    let before = device.state();
    world.serve_registry(&backup);
    device.login_with_password().unwrap_err();
    device.restore().unwrap();
    assert_eq!(device.state(), before);
    device.login_with_password().unwrap();
}

/// 失効を足すと、確認値の次の版で終わる。常駐サービスの控えは、登録し直すまで変わらない。
#[test]
fn an_extra_revocation_ends_above_the_checkpoint() {
    let world = World::new();
    let device = prepared(&world, false);
    let extra = device.register_other();
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    world.serve_registry(&backup);
    let revoke = [extra.clone(), id.clone()];
    device
        .restore_while(Some("y"), &revoke, false, None)
        .0
        .unwrap();
    let (registry, pin, copy, service) = device.state();
    assert_eq!(registry.version, before.0.version + 1);
    assert!(is_revoked(&registry, &extra) && is_revoked(&registry, &id));
    assert_eq!(pin, registry.checkpoint().unwrap());
    assert_eq!(copy, Some(registry));
    assert_eq!(service, before.3);
    device.login_with_password().unwrap();
    device.install_setup(&pin);
    device.create_vault("after").unwrap();
}

/// 1：復元を確認しないか、制御端末が無ければ、何も変えない。
#[test]
fn an_unconfirmed_restore_changes_nothing() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    world.serve_registry(&backup);
    for confirm in [Some("n"), Some(""), None] {
        device.refused(confirm, &[]);
    }
}

/// 2：サーバが古い一覧を返しただけでは、どのコマンドも一覧を登録し直さない。
#[test]
fn an_old_registry_is_never_restored_silently() {
    for only_created in [false, true] {
        let world = World::new();
        let device = prepared(&world, only_created);
        let (backup, id) = device.revoke_after_backup();
        device.try_sync().unwrap();
        let mut before = device.state();
        before.0 = backup.clone();
        world.serve_registry(&backup);
        device.revocation_error(&id);
        let _ = device.login_with_password();
        let _ = device.try_sync();
        let _ = device.unlock_with_password();
        assert_eq!(device.state(), before);
    }
}

/// 3・5：写しが無い、確認値と違う、別の Account Key のもの、MAC が合わない。
#[test]
fn an_unusable_copy_is_not_restored() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let copy = device.copy().unwrap();
    world.serve_registry(&backup);
    let path = device.home.dir().join(COPY);
    let write = |registry: &CreatorRegistry| {
        std::fs::write(&path, serde_json::to_vec(registry).unwrap()).unwrap();
    };
    let assert_guided = |error: String| {
        assert!(
            error.contains("docs/agents/creator-key-revocation.md")
                && error.contains(AFTER_RESTORE),
            "{error}"
        );
    };

    std::fs::remove_file(&path).unwrap();
    assert_guided(device.refused(Some("y"), &[]));
    // 写しが無ければ、失効させる署名鍵を指定しても、サーバの古い一覧からは作らない。
    assert_guided(device.refused(Some("y"), std::slice::from_ref(&id)));

    let mut changed = copy.clone();
    for signer in &mut changed.signers {
        signer.revoked = false;
    }
    changed.authenticate(&world.keys.account_key).unwrap();
    write(&changed);
    assert_guided(device.refused(Some("y"), &[]));

    let mut other = copy.clone();
    other.account_key_id = "0".repeat(32);
    let pin = other.authenticate(&world.keys.account_key).unwrap();
    device.home.save_creator_pin(&pin, true).unwrap();
    write(&other);
    assert_guided(device.refused(Some("y"), &[]));
}

/// 4：サーバの一覧の MAC が合わないか、同じ ID で公開鍵が違えば、合わせない。
#[test]
fn a_broken_server_registry_is_not_merged() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();

    let mut forged = backup.clone();
    forged.signers.retain(|s| s.signer_id == id);
    let mut conflict = backup.clone();
    let other = serk_core::creator::CreatorSigningKey::generate().unwrap();
    for signer in conflict.signers.iter_mut().filter(|s| s.signer_id == id) {
        signer.public_key = other.public_key();
    }
    conflict.authenticate(&world.keys.account_key).unwrap();
    for registry in [forged, conflict] {
        world.serve_registry(&registry);
        device.refused(Some("y"), &[]);
    }
}

/// 6：失効を戻すと開けなくなる Vault があれば、名前を示して止まる。`--force` なら Windows Hello で承認して進む。
#[test]
fn vaults_of_a_revoked_signer_stop_the_restore() {
    let world = World::new();
    let device = world.approval_device("device");
    let id = device.create_vault("made").unwrap();
    device.write(&id, "api").unwrap();
    let backup = world.registry();
    advance_registry(&device, std::slice::from_ref(&id), |signers| {
        signers[0].revoked = true;
    });
    device.install_setup(&device.home.creator_pin().unwrap().unwrap());
    device.try_sync().unwrap();
    let before = device.state();
    world.serve_registry(&backup);

    let error = device.refused(Some("y"), &[]);
    assert!(error.contains(&format!("made（{id}）")), "{error}");
    assert!(error.contains("ローテーション"), "{error}");

    let (result, shown) = device.restore_while(Some("y"), &[], true, None);
    result.unwrap();
    assert!(shown.contains(&format!("made（{id}）")), "{shown}");
    assert_eq!(device.state(), before);
}

/// 9：途中の版で止まった一覧は、流し直すと最後まで戻る。途中でも、控えのあるほかの端末は何も失わない。
#[test]
fn a_partly_restored_registry_is_finished_by_the_next_run() {
    let world = World::new();
    let device = prepared(&world, true);
    let made = device.home.load_cache().unwrap().vaults;
    let made = made.keys().next().unwrap();
    device.write(made, "api").unwrap();
    let (backup, id) = device.revoke_after_backup();
    device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    let mut partial = before.0.clone();
    for version in backup.version + 1..before.0.version {
        partial.version = version;
        partial.authenticate(&world.keys.account_key).unwrap();
        world.serve_registry(&partial);
        // 確認値より古いので止まるが、確認値・写し・常駐サービスの控えは変わらない。
        assert!(is_revoked(&partial, &id));
        device.login_with_password().unwrap_err();
        let now = device.state();
        assert_eq!(
            (now.1, now.2, now.3),
            (before.1.clone(), before.2.clone(), before.3.clone())
        );
    }
    device.restore().unwrap();
    assert_eq!(device.state(), before);
    device.login_with_password().unwrap();
}

/// 途中の版は、復元の前の版を知らない端末には、新しい一覧として届く。最後の版まで続けて受け入れる。
#[test]
fn a_device_that_only_knew_the_backup_follows_every_step() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.revoke_after_backup();
    let last = world.registry();
    let behind = world.device("behind");
    behind
        .home
        .save_creator_pin(&backup.checkpoint().unwrap(), true)
        .unwrap();
    let mut step = last.clone();
    for version in backup.version + 1..=last.version {
        step.version = version;
        let pin = step.authenticate(&world.keys.account_key).unwrap();
        let known = behind.home.creator_pin().unwrap().unwrap();
        let account = &world.keys.account_key;
        step.verify(
            account,
            &world.account_id,
            &world.keys.account_key_id,
            &known,
        )
        .unwrap();
        behind.home.save_creator_pin(&pin, false).unwrap();
        assert!(is_revoked(&step, &id));
    }
    assert_eq!(step, last);
}

/// 10：確認しているあいだにほかの端末が一覧を変えたら止まり、流し直すと両方が残る。
#[test]
fn a_change_made_meanwhile_is_kept_by_the_next_run() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    world.serve_registry(&backup);

    let key = serk_core::creator::CreatorSigningKey::generate().unwrap();
    let mut changed = backup.clone();
    changed.version += 1;
    changed
        .register(CreatorSigner {
            signer_id: key.signer_id(),
            service_id: "2".repeat(32),
            public_key: key.public_key(),
            revoked: false,
        })
        .unwrap();
    changed.authenticate(&world.keys.account_key).unwrap();
    let json = serde_json::to_string(&changed).unwrap();
    let version = changed.version;
    let db = world.f.server.db();
    let meanwhile = move || {
        db.exec(&format!(
            "UPDATE creator_registries SET version = {version}, registry_json = '{json}'"
        ));
    };
    let (result, _) = device.restore_while(Some("y"), &[], false, Some(Box::new(meanwhile)));
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("もう一度実行してください"), "{error}");
    assert_eq!(world.registry(), changed);

    // 13：版は確認値と同じで、内容だけが違う。
    assert_eq!(changed.version, before.1.version);
    let (result, shown) = device.restore_while(Some("y"), &[], false, None);
    result.unwrap();
    assert!(
        shown.contains("一致しません") && !shown.contains("より前"),
        "{shown}"
    );
    let (registry, pin, ..) = device.state();
    assert_eq!(registry.version, before.0.version + 1);
    assert!(is_revoked(&registry, &id) && !is_revoked(&registry, &key.signer_id()));
    assert_eq!(pin, registry.checkpoint().unwrap());
}

/// 8・11：サーバが偽って古い一覧を返し、利用者が確認しても、失効は有効に戻らず、控えも下がらない。
#[test]
fn a_lying_server_cannot_undo_a_revocation() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    for _ in 0..2 {
        world.serve_registry(&backup);
        device.restore().unwrap();
        let now = device.state();
        assert!(is_revoked(&now.0, &id));
        assert_eq!(now, before);
    }
    // 本当の一覧を返すようになれば、戻すものは無い。
    let (result, shown) = device.restore_while(Some("y"), &[], false, None);
    result.unwrap();
    assert_eq!(shown, "");
    assert_eq!(device.state(), before);
    device.refused(Some("y"), std::slice::from_ref(&id));
}

/// 12：アイテムも前の版に戻っていて同期が止まる端末でも戻せる。確認済みの版とキャッシュは変えない。
#[test]
fn the_restore_does_not_need_a_sync() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("device");
    device.write(&dev, "api").unwrap();
    device
        .without_password(|ctx| {
            let options = EditOptions {
                fields: vec![],
                generate: vec![],
                remove: vec![],
                title: None,
                kind: None,
                tags: Some(vec!["second".into()]),
            };
            items::item_edit(ctx, Some(&dev), "api", &options)
        })
        .unwrap();
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    world.serve_registry(&backup);
    world.f.server.exec(
        "UPDATE items SET revision = revision - 1, version = (SELECT sync_seq + 1 FROM users)",
        &[],
    );
    world
        .f
        .server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    device.try_sync().unwrap_err();
    let files = || {
        ["known-revisions.json", "cache.json"]
            .map(|name| std::fs::read(device.home.dir().join(name)).unwrap())
    };
    let kept = files();
    device.restore().unwrap();
    assert_eq!(device.state(), before);
    assert_eq!(files(), kept);
}

// ---------------------------------------------------------------------------
// 版は新しいのに、失効が消えた一覧（#401）
// ---------------------------------------------------------------------------

const LOST: &str = "失効になっていません";

/// 復元のあとに、別の端末が `backup` に署名鍵を 2 つ登録した一覧。版は復元の前より新しい。
fn grown(world: &World, backup: &CreatorRegistry) -> CreatorRegistry {
    let mut registry = backup.clone();
    for _ in 0..2 {
        let key = serk_core::creator::CreatorSigningKey::generate().unwrap();
        registry
            .register(CreatorSigner {
                signer_id: key.signer_id(),
                service_id: "3".repeat(32),
                public_key: key.public_key(),
                revoked: false,
            })
            .unwrap();
        registry.version += 1;
    }
    registry.authenticate(&world.keys.account_key).unwrap();
    registry
}

#[track_caller]
fn assert_lost(result: anyhow::Result<()>, id: &str) {
    let error = format!("{:#}", result.unwrap_err());
    assert!(
        error.contains(LOST) && error.contains(id) && error.contains(RESTORE_COMMAND),
        "{error}"
    );
}

/// 一覧を受け入れるどの操作でも止まり、確認値・写し・常駐サービスの控えを進めない。一覧から消えていても
/// 同じ。戻すと、ほかの端末の登録を残したまま、サーバの次の版で終わる。
#[test]
fn a_newer_registry_without_a_known_revocation_is_not_accepted() {
    for (only_created, missing) in [(true, false), (true, true), (false, false)] {
        let world = World::new();
        let device = prepared(&world, only_created);
        let (backup, id) = device.revoke_after_backup();
        device.try_sync().unwrap();
        let before = device.state();
        let mut lost = grown(&world, &backup);
        if missing {
            lost.signers.retain(|signer| signer.signer_id != id);
            lost.authenticate(&world.keys.account_key).unwrap();
        }
        assert!(lost.version > before.1.version);
        world.serve_registry(&lost);
        device.try_sync().unwrap();

        let (ctx, _) = device.ctx(&[]);
        assert_lost(crate::account::creator_signer_rows(&ctx).map(drop), &id);
        for register in [false, true] {
            let result = if register {
                crate::local_transfer::register_vault_creator(&ctx, false)
            } else {
                crate::local_transfer::trust_local_creator_checkpoint(&ctx)
            };
            assert_lost(result, &id);
        }
        let pin = device.home.dir().join("exported.json");
        let exported = lost.checkpoint().unwrap();
        std::fs::write(&pin, serde_json::to_vec(&exported).unwrap()).unwrap();
        assert_lost(session::trust_creator_checkpoint(&ctx, &pin), &id);
        let error = device.revocation_error(&id);
        assert!(
            error.contains("署名鍵を失効していません") && error.contains(LOST),
            "{error}"
        );
        if only_created {
            let vaults = device.home.load_cache().unwrap().vaults;
            let made = vaults.keys().next().unwrap();
            assert_lost(device.write(made, "api"), &id);
            assert_lost(device.login_with_password(), &id);
        } else {
            device.login_with_password().unwrap();
        }
        let now = device.state();
        assert_eq!((now.1, now.2, now.3), (before.1, before.2, before.3));

        let refused = device.state();
        for confirm in [Some("n"), None] {
            device.refused(confirm, &[]);
        }
        assert_eq!(device.state(), refused);
        let (result, shown) = device.restore_while(Some("y"), &[], false, None);
        result.unwrap();
        assert!(shown.contains(LOST) && shown.contains(&id), "{shown}");
        let (registry, pin, copy, _) = device.state();
        assert_eq!(registry.version, lost.version + 1);
        assert!(is_revoked(&registry, &id));
        for signer in &lost.signers {
            assert!(
                registry
                    .signers
                    .iter()
                    .any(|s| s.signer_id == signer.signer_id)
            );
        }
        assert_eq!(pin, registry.checkpoint().unwrap());
        assert_eq!(copy, Some(registry));
        device.login_with_password().unwrap();
        device.install_setup(&pin);
        device.create_vault("after").unwrap();
    }
}

/// 常駐サービスが先に受け入れていても、ログインで端末の確認値に取り込まない。戻したあとの版は、
/// 常駐サービスの控えより上になる。
#[test]
fn a_service_that_accepted_the_registry_does_not_pass_it_on() {
    let world = World::new();
    let device = prepared(&world, true);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let before = device.state();
    let lost = grown(&world, &backup);
    world.serve_registry(&lost);
    device.install_setup(&lost.checkpoint().unwrap());
    assert_lost(device.login_with_password(), &id);
    // サービスの控えと一覧が同じでも、Vault を作らない。
    device.try_sync().unwrap();
    assert_lost(device.create_vault("late").map(drop), &id);
    let now = device.state();
    assert_eq!((now.1, now.2), (before.1, before.2));
    device.restore().unwrap();
    let restored = device.home.creator_pin().unwrap().unwrap();
    assert!(restored.version > device.service_pin().version);
    device.install_setup(&restored);
    device.login_with_password().unwrap();
    device.create_vault("after").unwrap();
}

/// 中身を確かめられずに確認値だけが進んだ端末でも、一覧を使う所で止まる。写しは古いまま残り、戻せる。
#[test]
fn a_checkpoint_taken_without_the_registry_does_not_hide_the_loss() {
    let world = World::new();
    let device = prepared(&world, true);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let known = device.copy().unwrap();
    let lost = grown(&world, &backup);
    let pin = lost.checkpoint().unwrap();
    let path = device.home.dir().join("exported.json");
    std::fs::write(&path, serde_json::to_vec(&pin).unwrap()).unwrap();
    let (mut ctx, _) = device.ctx(&[]);
    ctx.no_sync = true;
    session::trust_creator_checkpoint(&ctx, &path).unwrap();
    assert_eq!(device.home.creator_pin().unwrap().unwrap(), pin);

    // 確認値より前の一覧に戻すには、確認値と同じ写しが要る。
    world.serve_registry(&backup);
    let error = device.refused(Some("y"), &[]);
    assert!(error.contains(AFTER_RESTORE), "{error}");

    world.serve_registry(&lost);
    device.try_sync().unwrap();
    let last = || {
        device
            .home
            .last_creator_registry(&known.account_id, &known.account_key_id)
    };
    assert_eq!(last(), Some(known.clone()));
    let vaults = device.home.load_cache().unwrap().vaults;
    let made = vaults.keys().next().unwrap();
    assert_lost(device.write(made, "api"), &id);
    assert_lost(device.login_with_password(), &id);
    device.restore().unwrap();
    assert!(is_revoked(&world.registry(), &id));
    assert_eq!(world.registry().version, lost.version + 1);
    device.login_with_password().unwrap();
}

/// 失効の足された新しい一覧は、確認なしで受け入れる。同期の前のキャッシュの一覧では止めない。
#[test]
fn ordinary_changes_do_not_stop() {
    let world = World::new();
    let device = prepared(&world, true);
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    crate::account::ensure_revocations_kept(&device.home, &backup).unwrap();
    let (_, second) = device.revoke_after_backup();
    device.try_sync().unwrap();
    assert!(is_revoked(&device.copy().unwrap(), &second));
    device.login_with_password().unwrap();
}

impl Device<'_> {
    fn write_copy(&self, registry: &CreatorRegistry) {
        let bytes = serde_json::to_vec(registry).unwrap();
        std::fs::write(self.home.dir().join(COPY), bytes).unwrap();
    }

    fn last_copy(&self) -> CreatorRegistry {
        let world = self.world;
        self.home
            .last_creator_registry(&world.account_id, &world.keys.account_key_id)
            .unwrap()
    }
}

/// この版に上げた直後（写しがまだ無い）に、サーバが MAC だけの違う一覧を返しても、そのあとの失効が消えた
/// 一覧を受け入れず、次の版も登録しない。戻すと、失効が戻る。
#[test]
fn a_wrong_mac_from_the_server_does_not_disable_the_check() {
    for (only_created, pin_moved) in [(false, false), (true, false), (true, true)] {
        let world = World::new();
        let device = prepared(&world, only_created);
        let extra = device.register_other();
        let (backup, id) = device.revoke_after_backup();
        let known = world.registry();
        std::fs::remove_file(device.home.dir().join(COPY)).unwrap();
        let mut wrong = known.clone();
        wrong.mac.clone_from(&backup.mac);
        world.serve_registry(&wrong);
        device.try_sync().unwrap();
        assert_eq!(device.last_copy(), wrong);

        let lost = grown(&world, &backup);
        if pin_moved {
            // 中身を見られずに、確認値だけが先に進んだ。
            let pin = lost.checkpoint().unwrap();
            device.home.save_creator_pin(&pin, true).unwrap();
        }
        world.serve_registry(&lost);
        let before = device.state();
        let _ = device.try_sync();
        assert_eq!(device.login_with_password().is_err(), only_created);
        assert!(device.revocation_error(&extra).contains(LOST));
        let (ctx, _) = device.ctx(&[]);
        assert_lost(
            crate::local_transfer::register_vault_creator(&ctx, false),
            &id,
        );
        assert_eq!(device.state(), before);
        assert_eq!(device.last_copy(), wrong);

        device.restore().unwrap();
        let registry = world.registry();
        assert_eq!(registry.version, lost.version + 1);
        assert!(is_revoked(&registry, &id) && !is_revoked(&registry, &extra));
        assert_eq!(device.copy(), Some(registry));
        device.login_with_password().unwrap();
    }
}

/// MAC の合わない写しからは、失効だけを使う。写しにしか無い有効な署名鍵を、新しい MAC で広げない。
#[test]
fn a_forged_copy_cannot_add_a_signer() {
    let world = World::new();
    let device = prepared(&world, false);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let key = serk_core::creator::CreatorSigningKey::generate().unwrap();
    let mut forged = device.copy().unwrap();
    forged
        .register(CreatorSigner {
            signer_id: key.signer_id(),
            service_id: "4".repeat(32),
            public_key: key.public_key(),
            revoked: false,
        })
        .unwrap();
    // 同じ OS ユーザーのコードが、写しと確認値をそろえて書き換えた。
    device.write_copy(&forged);
    std::fs::write(
        device.home.dir().join("creator-registry-pin.json"),
        serde_json::to_vec(&forged.checkpoint().unwrap()).unwrap(),
    )
    .unwrap();
    for registry in [&backup, &grown(&world, &backup)] {
        world.serve_registry(registry);
        let _ = device.restore();
        let served = world.registry();
        assert!(
            !served
                .signers
                .iter()
                .any(|s| s.signer_id == key.signer_id())
        );
        assert!(served.version == registry.version || is_revoked(&served, &id));
    }
}

impl Device<'_> {
    /// 写しを、`change` で変えて版だけを大きくしたものに書き換える（MAC は合わない）。`pin` なら確認値もそろえる。
    fn forge_copy(&self, pin: bool, change: impl Fn(&mut CreatorSigner)) {
        let mut forged = self.copy().unwrap();
        forged.version += 5;
        forged.signers.iter_mut().for_each(change);
        self.write_copy(&forged);
        if pin {
            std::fs::write(
                self.home.dir().join("creator-registry-pin.json"),
                serde_json::to_vec(&forged.checkpoint().unwrap()).unwrap(),
            )
            .unwrap();
        }
    }
}

/// 失効を消して版だけを大きくした偽の写しがあっても、失効の消えた一覧を高い版で登録しない。
#[test]
fn the_version_of_a_forged_copy_is_not_trusted() {
    for pin in [false, true] {
        let world = World::new();
        let device = prepared(&world, false);
        let (backup, _) = device.revoke_after_backup();
        device.try_sync().unwrap();
        let mut progressed = world.registry();
        progressed.version += 1;
        progressed.authenticate(&world.keys.account_key).unwrap();
        device.forge_copy(pin, |signer| signer.revoked = false);

        // サーバの一覧が古ければ、手順書に案内して止まる。
        world.serve_registry(&backup);
        let error = device.refused(Some("y"), &[]);
        assert!(error.contains(AFTER_RESTORE), "{error}");

        // サーバの一覧が新しくて失効が残っていれば、版だけを上げる登録はしない。
        world.serve_registry(&progressed);
        let before = device.state();
        let (_, shown) = device.restore_while(Some("y"), &[], false, None);
        assert_eq!(shown, "");
        assert_eq!(device.state(), before);
    }
}

/// 版を大きくした偽の写しでも、残っている失効は使う。サーバの次の版で終え、写しの版まで上げない。
#[test]
fn a_forged_version_neither_hides_a_lost_revocation_nor_raises_the_result() {
    let world = World::new();
    let device = prepared(&world, true);
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    device.forge_copy(false, |_| {});
    let lost = grown(&world, &backup);
    world.serve_registry(&lost);
    assert_lost(device.login_with_password(), &id);
    device.restore().unwrap();
    let registry = world.registry();
    assert_eq!(registry.version, lost.version + 1);
    assert!(is_revoked(&registry, &id));
    device.login_with_password().unwrap();
}

/// 書き換えられた写しで失効になっている署名鍵が、サーバで有効なら、止まる側に倒す。何も登録しない。
#[test]
fn a_forged_revocation_in_the_copy_stops() {
    let world = World::new();
    let device = prepared(&world, true);
    device.register_other();
    device.try_sync().unwrap();
    let mut forged = device.copy().unwrap();
    for signer in &mut forged.signers {
        signer.revoked = true;
    }
    device.write_copy(&forged);
    let served = world.registry();
    let error = format!("{:#}", device.login_with_password().unwrap_err());
    assert!(error.contains(LOST), "{error}");
    assert_eq!(world.registry(), served);
}

/// サービスは入っていても、この利用者が登録（enroll）していない端末では、user モードに切り替わる。失効も
/// 復元も止めない。サービスにつながったままの失敗は止める。
#[test]
fn an_unenrolled_user_can_still_revoke_and_restore() {
    for restore in [false, true] {
        let world = World::new();
        world.create_vault("dev");
        world.agent.use_user_mode();
        let device = world.password_device("user");
        let extra = device.register_other();
        let (backup, id) = device.revoke_after_backup();
        device.try_sync().unwrap();
        let known = world.registry();
        world.agent.use_service();
        world.agent.unenroll_at("");
        if restore {
            world.serve_registry(&backup);
            device.restore().unwrap();
            assert_eq!(world.registry(), known);
        } else {
            let sk = world.f.sk_text();
            let (ctx, _) = device.ctx(&[PASSWORD, &sk]);
            crate::account::revoke_creator(&ctx, &extra, false).unwrap();
            assert!(is_revoked(&world.registry(), &extra));
        }
        assert!(is_revoked(&world.registry(), &id));
    }
}

// ---------------------------------------------------------------------------
// #390 のレビューの指摘
// ---------------------------------------------------------------------------

/// 常駐サービスの控えだけが、この端末の知らない失効まで進んでいれば、その失効が消えた一覧を登録しない。
/// 失効のコマンドも、サーバが端末の確認値と同じ版まで戻っていても止まる。
#[test]
fn a_newer_service_checkpoint_stops_the_change() {
    let world = World::new();
    let device = prepared(&world, false);
    let unknown = device.register_other();
    let (backup, id) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let known = world.registry();
    // 別の設定フォルダが `unknown` を失効させ、常駐サービスの控えだけが進んだ。
    let mut newest = known.clone();
    newest.version += 1;
    for signer in &mut newest.signers {
        signer.revoked |= signer.signer_id == unknown;
    }
    let service = newest.authenticate(&world.keys.account_key).unwrap();
    device.install_setup(&service);

    world.serve_registry(&backup);
    for revoke in [&[][..], std::slice::from_ref(&id)] {
        let error = device.refused(Some("y"), revoke);
        assert!(error.contains(AFTER_RESTORE), "{error}");
    }
    world.serve_registry(&known);
    let error = device.revocation_error(&unknown);
    assert!(error.contains(RESTORE_COMMAND), "{error}");

    // 控えと同じ一覧に戻れば、ふつうに使える。
    world.serve_registry(&newest);
    let (result, shown) = device.restore_while(Some("y"), &[], false, None);
    result.unwrap();
    assert_eq!(shown, "");
    device.login_with_password().unwrap();
    assert_eq!(device.home.creator_pin().unwrap().unwrap(), service);
}

/// 常駐サービスの控えが、端末の確認値より古いだけなら止めない。
#[test]
fn an_older_service_checkpoint_does_not_stop_the_restore() {
    let world = World::new();
    let device = prepared(&world, false);
    let backup = world.registry();
    device.revoke_after_backup();
    device.register_other();
    device.try_sync().unwrap();
    let before = device.state();
    assert!(before.3.version < before.1.version);
    world.serve_registry(&backup);
    assert!(backup.version < before.3.version);
    device.restore().unwrap();
    assert_eq!(device.state(), before);
}

/// 同じ版で中身の違う控えと、控えを読めないときも、無視せずに止まる。
#[test]
fn a_conflicting_or_unreadable_service_checkpoint_stops_the_change() {
    let world = World::new();
    let device = prepared(&world, false);
    let unknown = device.register_other();
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let known = world.registry();

    world.agent.refuse(Some("svc creator_checkpoint".into()));
    let sk = world.f.sk_text();
    let assert_unreadable = |result: anyhow::Result<()>| {
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("チェックポイントを読めません"), "{error}");
    };
    let (ctx, _) = device.ctx(&[PASSWORD, &sk]);
    assert_unreadable(crate::account::revoke_creator(&ctx, &unknown, false));
    assert_unreadable(device.restore());
    assert_eq!(world.registry(), known);
    world.serve_registry(&backup);
    assert_unreadable(device.restore());
    assert_eq!(world.registry(), backup);
    world.agent.refuse(None);

    // この端末の確認値と写しだけが、同じ版の別の一覧に替わった。
    let mut fork = known.clone();
    for signer in &mut fork.signers {
        signer.revoked = false;
    }
    let pin = fork.authenticate(&world.keys.account_key).unwrap();
    let folder = device.home.dir();
    for (name, bytes) in [
        ("creator-registry-pin.json", serde_json::to_vec(&pin)),
        (COPY, serde_json::to_vec(&fork)),
    ] {
        std::fs::write(folder.join(name), bytes.unwrap()).unwrap();
    }
    assert_eq!(device.service_pin().version, pin.version);
    world.serve_registry(&backup);
    let error = device.refused(Some("y"), &[]);
    assert!(error.contains(AFTER_RESTORE), "{error}");
}

/// MAC だけが違う写しは、正しい一覧を確かめたときに書き直す。
#[test]
fn a_copy_with_a_wrong_mac_is_replaced() {
    let world = World::new();
    let device = prepared(&world, true);
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    let mut forged = device.copy().unwrap();
    forged.mac.clone_from(&backup.mac);
    std::fs::write(
        device.home.dir().join(COPY),
        serde_json::to_vec(&forged).unwrap(),
    )
    .unwrap();
    device.login_with_password().unwrap();
    assert_eq!(device.copy(), Some(world.registry()));
}

/// 一覧を戻した直後と失効の直後に、同期しなくても、Windows Hello で作った Vault を使える。
#[test]
fn a_created_vault_is_usable_right_after_the_registry_changes() {
    let world = World::new();
    let device = prepared(&world, true);
    let vaults = device.home.load_cache().unwrap().vaults;
    let made = vaults.keys().next().unwrap().clone();
    device.write(&made, "api").unwrap();
    let extra = device.register_other();
    let (backup, _) = device.revoke_after_backup();
    device.try_sync().unwrap();
    device.unlock().unwrap();
    let read = || {
        device.without_password(|ctx| {
            let account = ctx.home.account()?;
            let cache = ctx.home.load_cache()?;
            let mut keys = session::open_keys(ctx, &account)?;
            keys.vault_name(&cache.vaults[&made]).map(drop)
        })
    };
    read().unwrap();

    let sk = world.f.sk_text();
    let (ctx, _) = device.ctx(&[PASSWORD, &sk]);
    crate::account::revoke_creator(&ctx, &extra, false).unwrap();
    device.read(&made, "api").unwrap();
    read().unwrap();

    world.serve_registry(&backup);
    let _ = device.try_sync();
    device.restore().unwrap();
    device.read(&made, "api").unwrap();
    read().unwrap();
}
