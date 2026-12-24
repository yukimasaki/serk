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

/// 鍵が変わった Vault のためにパスワードを入力しても、登録していない Vault は登録しない。
#[test]
fn a_password_registers_only_the_registered_vaults_again() {
    let world = World::new();
    let used = world.create_vault("used");
    let device = world.password_device("pw");
    let unused = world.create_vault("unused");
    device.change_config(|config| config.stored.get_mut(&used).unwrap().key_epoch += 1);
    let (ctx, prompts) = device.ctx(&[PASSWORD]);
    let told = notices(|| session::unlock(&ctx, 60, false).unwrap());
    assert_eq!(prompts.asked.borrow().len(), 1);
    device.write(&used, "api").unwrap();
    assert!(!device.agent_config().stored.contains_key(&unused));
    assert!(told.iter().any(|text| text.contains(&unused)), "{told:?}");

    // この端末で Vault を作ったときも、登録するのは新しい Vault だけ。
    let (ctx, _) = device.ctx(&[PASSWORD]);
    items::vault_create(&ctx, "made", "", false).unwrap();
    let config = device.agent_config();
    assert_eq!(config.stored.len(), 2);
    assert!(!config.stored.contains_key(&unused));

    // `--rekey` は、すべて登録する。
    device.unlock_with_password().unwrap();
    assert!(device.agent_config().stored.contains_key(&unused));
}

/// 最後の 1 つの登録を利用者が解除した端末は、最初の登録がまだの端末とは違い、パスワードを求めない。
#[test]
fn removing_the_last_registration_does_not_need_the_password() {
    let world = World::new();
    let id = world.create_vault("only");
    let device = world.password_device("pw");
    device
        .without_password(|ctx| crate::local_transfer::forget_vault(ctx, &id))
        .unwrap();
    assert!(device.agent_config().stored.is_empty());
    let told = notices(|| device.unlock().unwrap());
    assert!(told.iter().any(|text| text.contains(&id)), "{told:?}");
    // 案内のとおりに、もう一度登録できる。
    device.deposit(&id).unwrap();
    device.write(&id, "api").unwrap();
}

/// 案内する `--rekey` が、マスターパスワードのほかに Secret Key も聞くことを伝える。
#[test]
fn the_rekey_guide_mentions_the_secret_key() {
    let world = World::new();
    world.create_vault("used");
    let device = world.password_device("pw");
    world.create_vault("unused");
    let told = notices(|| device.unlock().unwrap());
    assert!(
        told.iter()
            .any(|text| text.contains("--rekey") && text.contains("Secret Key")),
        "{told:?}"
    );
}
