//! キャッシュに無い Vault の登録の記録を、登録のやり直しで消さない（#425）。

use super::*;
use crate::state::Cache;

impl Device<'_> {
    /// 同期しない `run` が、何も聞かず、端末の設定とエージェントの鍵を変えずに、`serk sync` を案内して失敗する。
    fn assert_sync_is_needed(&self, run: impl FnOnce(&Ctx) -> anyhow::Result<()>) {
        let before = self.agent_config();
        let sk = self.world.f.sk_text();
        let (mut ctx, prompts) = self.ctx(&[PASSWORD, &sk]);
        ctx.no_sync = true;
        let (result, stored) = self.stored_during(|| run(&ctx));
        assert_eq!(self.agent_config(), before);
        let error = format!("{:#}", result.unwrap_err());
        assert!(error.contains("`serk sync`"), "{error}");
        assert_eq!(stored, [""; 0]);
        assert!(prompts.asked.borrow().is_empty());
    }
}

/// キャッシュが空のまま登録をやり直すと、記録を残して止まる。同期すれば、やり直せる。
#[test]
fn rekey_with_an_empty_cache_keeps_the_records() {
    let world = World::new();
    let dev = world.create_vault("dev");
    let device = world.password_device("pw");
    let made = device.create_vault("made").unwrap();
    device.home.save_cache(&Cache::default()).unwrap();
    device.assert_sync_is_needed(|ctx| session::unlock(ctx, 60, true));

    device.without_password(session::sync_command).unwrap();
    device.rekey_without_sync().unwrap();
    device.write(&dev, "api").unwrap();
    device.write(&made, "api").unwrap();
}

/// 使えないキャッシュしか無く、同期にも失敗したときも、記録を残して止まる。
#[test]
fn rekey_after_a_failed_sync_keeps_the_records() {
    let world = World::new();
    let id = world.create_vault("dev");
    let device = world.password_device("pw");
    let mut cache = device.home.load_cache().unwrap();
    let mut vault = cache.vaults[&id].clone();
    vault.id = "x y".into();
    cache.vaults.insert("x y".into(), vault);
    device.home.save_cache(&cache).unwrap();
    let before = device.agent_config();
    let url = device.home.account().unwrap().server;
    let fail_sync = |sent: &[u8]| {
        if sent.starts_with(b"GET /api/v1/sync?") {
            Relayed::Close
        } else {
            Relayed::Forward
        }
    };
    device.set_server(&relay_if(&world.f.server.url, fail_sync, None));
    let result = device.unlock_with_password();
    device.set_server(&url);
    assert_eq!(device.agent_config(), before);
    let error = format!("{:#}", result.unwrap_err());
    assert!(error.contains("`serk sync`"), "{error}");
}

/// ほかの Vault がキャッシュにあっても、まだ取り込んでいない Vault の記録を消さない。
#[test]
fn rekey_keeps_the_record_of_a_vault_not_synced_yet() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("pw");
    let older = device.home.load_cache().unwrap();
    // 作成のあとの同期に失敗すると、記録だけがあり、キャッシュには無い。
    let made = device.create_vault("made").unwrap();
    device.home.save_cache(&older).unwrap();
    device.assert_sync_is_needed(|ctx| session::unlock(ctx, 60, true));

    device.unlock_with_password().unwrap();
    device.write(&made, "api").unwrap();
}

/// `--rekey` を付けない解錠が登録をやり直すときも、記録を残して止まる。
#[test]
fn an_unlock_that_registers_again_keeps_the_records() {
    let world = World::new();
    world.create_vault("dev");
    let device = world.password_device("pw");
    device.change_config(|config| config.sealed_secret_key = None);
    device.home.save_cache(&Cache::default()).unwrap();
    device.assert_sync_is_needed(|ctx| session::unlock(ctx, 60, false));
}

/// サービスへの移行も、記録を残して止まる。
#[test]
fn migration_with_an_empty_cache_keeps_the_records() {
    let world = World::new();
    world.create_vault("dev");
    world.agent.use_user_mode();
    let device = world.password_device("pw");
    world.agent.use_service();
    device.home.save_cache(&Cache::default()).unwrap();
    device.assert_sync_is_needed(|ctx| session::agent_migrate_from(ctx, PolicySource::None));
}

/// サーバで削除された Vault の記録は、同期したあとの登録のやり直しで片付く。
#[test]
fn rekey_removes_the_record_of_a_vault_deleted_on_the_server() {
    let world = World::new();
    let kept = world.create_vault("kept");
    let deleted = world.create_vault("deleted");
    let device = world.password_device("pw");
    for id in [&deleted, &kept] {
        let vault = world.vault(id);
        session::with_api(&world.f.home, &world.f.account, |api| {
            api.delete_vault(id, vault.version, vault.sync_cursor)
        })
        .unwrap();
        device.without_password(session::sync_command).unwrap();
        device.rekey_without_sync().unwrap();
        assert!(!device.agent_config().stored.contains_key(id));
    }
}

/// 記録が無い端末は、キャッシュが空でも止めない。すべての登録を解除した端末も同じ。
#[test]
fn a_device_without_records_is_not_stopped() {
    let world = World::new();
    let id = world.create_vault("only");
    let device = world.password_device("pw");
    device
        .without_password(|ctx| crate::local_transfer::forget_vault(ctx, &id))
        .unwrap();
    device.home.save_cache(&Cache::default()).unwrap();
    let (mut ctx, prompts) = device.ctx(&[]);
    ctx.no_sync = true;
    session::unlock(&ctx, 60, false).unwrap();
    assert!(prompts.asked.borrow().is_empty());
    assert!(device.agent_config().unregistered_all);

    device.change_config(|config| config.unregistered_all = false);
    device.rekey_without_sync().unwrap();
}
