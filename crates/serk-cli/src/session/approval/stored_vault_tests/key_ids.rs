//! Vault の鍵の ID に、サーバとアカウントを入れる前の版で鍵を預けた端末（#368）。

use serk_core::local_transfer::legacy_vault_key_digest;

use super::*;
use crate::state::KeyMatch;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

impl Device<'_> {
    /// 預けた Vault の鍵の ID と控えを、前の版で預けた形にする。
    fn make_former(&self) {
        let account = self.home.account().unwrap();
        let owner = account.server_account().unwrap();
        for (id, stored) in &account.agent.unwrap().stored {
            let vault = self.world.vault(id);
            let key =
                crate::keys::deposited_vault_key_id(&owner, &account.tag, &vault, Some(stored));
            let kind = key.split(':').nth(1).unwrap();
            let digest = legacy_vault_key_digest(id, vault.generation, vault.key_epoch);
            let former = format!("{}:{kind}:{digest}", account.tag);
            assert!(self.world.agent.service.rename_key(&key, &former), "{key}");
        }
        self.change_config(|config| {
            for stored in config.stored.values_mut() {
                stored.scope = None;
            }
        });
        self.link().unlock().unwrap();
    }

    fn expose(&self, id: &str) -> anyhow::Result<()> {
        let (ctx, _) = self.ctx(&[]);
        session::agent_set_extension_vaults(&ctx, &[id.to_owned()], &[], false)
    }
}

/// 前の形の鍵は使わない。`serk unlock` が `:v:` を預け直し、`:w:` と `:c:` は `deposit-vault` を案内する。
#[test]
fn a_device_with_former_key_ids_deposits_its_keys_again() {
    let world = World::new();
    let plain = world.create_vault("plain");
    let device = world.password_device("device");
    let made = device.create_vault("made").unwrap();
    device.write(&plain, "before").unwrap();
    device.write(&made, "before").unwrap();
    device.make_former();

    for (id, guide) in [
        (&plain, "serk unlock".to_owned()),
        (&made, format!("serk agent deposit-vault {made}")),
    ] {
        let error = format!("{:#}", device.write(id, "during").unwrap_err());
        assert!(error.contains(&guide), "{error}");
        assert_eq!(world.items(id), 1);
        device.expose(id).unwrap_err();
    }

    // `--rekey` を付けなくても、預け直しに進む
    let sk = world.f.sk_text();
    let mut guided = String::new();
    let (ctx, _) = device.ctx(&[PASSWORD, &sk]);
    let shown = notices(|| session::unlock(&ctx, 60, false).unwrap());
    guided.push_str(&shown.join("\n"));
    assert!(
        guided.contains(&format!("serk agent deposit-vault {made}")),
        "{guided}"
    );
    device.write(&plain, "after").unwrap();
    device.assert_readable(&plain, "before");
    device.expose(&plain).unwrap();
    device.write(&made, "during").unwrap_err();

    device.deposit(&made).unwrap();
    device.write(&made, "after").unwrap();
    device.expose(&made).unwrap();
}

/// 前の形の鍵しか無ければ、預け直しが止まったときに、前の鍵を使えるとは言わない。
#[test]
fn an_unlock_that_cannot_deposit_does_not_promise_former_keys() {
    let world = World::new();
    let id = world.create_vault("plain");
    let device = world.password_device("device");
    let (url, broken) = world.with_account_request_while(Relayed::Close);
    device.set_server(&url);
    device.unlock_with_password().unwrap();
    device.make_former();
    let unlock = || {
        let sk = world.f.sk_text();
        session::unlock(&device.ctx(&[PASSWORD, &sk]).0, 60, false)
    };
    broken.store(true, std::sync::atomic::Ordering::Relaxed);
    let error = format!("{:#}", unlock().unwrap_err());
    assert!(error.contains("ロックは解除しました"), "{error}");
    assert!(!error.contains("使えます"), "{error}");
    device.write(&id, "during").unwrap_err();

    broken.store(false, std::sync::atomic::Ordering::Relaxed);
    unlock().unwrap();
    device.write(&id, "after").unwrap();
}

/// WebUI から預けた鍵だけの端末も、預け直せば使える。
#[test]
fn a_webui_deposit_with_a_former_key_id_is_deposited_again() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.write(&id, "before").unwrap();
    device.make_former();
    let error = format!("{:#}", device.write(&id, "during").unwrap_err());
    assert!(error.contains("serk "), "{error}");
    let error = format!("{:#}", device.unlock().unwrap_err());
    assert!(error.contains("serk agent deposit-vault"), "{error}");
    device.deposit(&id).unwrap();
    device.unlock().unwrap();
    device.write(&id, "after").unwrap();
    device.assert_readable(&id, "before");
}

/// 古いサービスには、どの道でも、鍵を送る前に止まる。
#[test]
fn an_agent_without_scoped_key_ids_gets_no_vault_keys() {
    let world = World::new();
    let id = world.create_vault("plain");
    let device = world.password_device("device");
    let keys = world.agent.service.key_ids();
    let account = || serde_json::to_value(device.home.account().unwrap()).unwrap();
    let before = account();
    world.agent.hide_capability("scoped_key_ids");
    let sent = world.agent.log().len();
    let tried = [
        device.unlock_with_password(),
        device.create_vault("made").map(drop),
        device.deposit(&id),
    ];
    for result in tried {
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("同じバージョンの serk-win-agent.exe"),
            "{error}"
        );
    }
    let log = world.agent.log().split_off(sent);
    for cmd in [
        "store_key",
        "begin_vault_creation",
        "local_vault_deposit_begin",
    ] {
        assert!(!log.iter().any(|line| line.contains(cmd)), "{log:?}");
    }
    assert_eq!(world.agent.service.key_ids(), keys);
    assert_eq!(account(), before);
}

/// 同じ端末で別のアカウントの ID になったら、前に預けた鍵は預けていないものとみなす。
#[test]
fn stored_keys_belong_to_the_account_they_were_deposited_for() {
    let world = World::new();
    let id = world.create_vault("plain");
    let device = world.password_device("device");
    let vault = world.vault(&id);
    assert!(device.agent_config().stored[&id].matches(&vault));
    device
        .home
        .update_account(|account| {
            account.account_id = Some(URL_SAFE_NO_PAD.encode([9; 16]));
            Ok(())
        })
        .unwrap();
    let stored = device.agent_config().stored[&id].clone();
    assert_eq!(stored.key_match(&vault), KeyMatch::Changed);
    assert!(!stored.matches(&vault));
}
