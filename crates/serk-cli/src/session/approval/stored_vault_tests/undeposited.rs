//! 鍵を預けていない Vault を残した端末の解錠（#417）。

use super::*;

/// 鍵を預けたことのない Vault を残していても、Windows Hello だけで解錠が終わる。
#[test]
fn a_vault_left_undeposited_does_not_need_the_password() {
    let world = World::new();
    let used = world.create_vault("used");
    let device = world.password_device("pw");
    let unused = world.create_vault("unused");
    world.agent.lock();
    device.unlock().unwrap();
    device.write(&used, "api").unwrap();
    assert!(!device.agent_config().stored.contains_key(&unused));
}

/// 残した Vault は、解錠と同期のたびに ID と登録のコマンドを知らせる。
#[test]
fn undeposited_vaults_are_listed_with_the_command() {
    let world = World::new();
    world.create_vault("used");
    let device = world.password_device("pw");
    let unused = world.create_vault("unused");
    let sync = || {
        device.without_password(session::sync_command).unwrap();
    };
    for told in [notices(|| device.unlock().unwrap()), notices(sync)] {
        assert!(
            told.iter()
                .any(|text| text.contains(&unused) && text.contains("serk agent deposit-vault")),
            "{told:?}"
        );
    }
    let error = device.write(&unused, "api").unwrap_err().to_string();
    assert!(
        error.contains(&format!("`serk agent deposit-vault {unused}`")),
        "{error}"
    );
    // 利用者が選べば、パスワードですべて登録できる。
    device.unlock_with_password().unwrap();
    device.write(&unused, "api").unwrap();
}

/// 登録した Vault の鍵が変わったときは「使わない Vault」とみなさず、今までどおりパスワードを求める。
/// 使わないなら、案内のコマンドで登録を解除できる。
#[test]
fn a_registered_vault_whose_key_changed_still_needs_the_password() {
    let world = World::new();
    world.create_vault("used");
    let changed = world.create_vault("changed");
    let device = world.password_device("pw");
    let changes: [fn(&mut crate::state::StoredVault); 3] = [
        |stored| stored.generation += 1,
        |stored| stored.key_epoch += 1,
        // サーバとアカウントを入れる前の形で預けた鍵（#368）。
        |stored| stored.scope = None,
    ];
    let before = device.agent_config();
    for change in changes {
        device.change_config(|config| {
            config.clone_from(&before);
            change(config.stored.get_mut(&changed).unwrap());
        });
        let (ctx, prompts) = device.ctx(&[]);
        let told = notices(|| {
            session::unlock(&ctx, 60, false).unwrap_err();
        });
        assert_eq!(prompts.asked.borrow().len(), 1);
        assert!(
            told.iter()
                .any(|text| text.contains(&changed) && text.contains("serk agent forget --vault")),
            "{told:?}"
        );
    }
    device
        .without_password(|ctx| crate::local_transfer::forget_vault(ctx, &changed))
        .unwrap();
    device.unlock().unwrap();
}

/// 控えが 1 つも無い端末は、最初の登録が済んでいないので、今までどおりパスワードを求める。
#[test]
fn the_first_registration_is_still_guided() {
    let world = World::new();
    let device = world.password_device("pw");
    let id = world.create_vault("first");
    let (ctx, prompts) = device.ctx(&[PASSWORD]);
    session::unlock(&ctx, 60, false).unwrap();
    assert_eq!(prompts.asked.borrow().len(), 1);
    device.write(&id, "api").unwrap();
}
