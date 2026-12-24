//! 鍵を預けた Vault の名前の確認（#418）。

use super::*;

impl Device<'_> {
    /// 名前で指して見つかる Vault の ID。
    fn find(&self, name: &str) -> anyhow::Result<String> {
        let (ctx, _) = self.ctx(&[]);
        let (_, store) = items::open_store(&ctx)?;
        Ok(store.vault(Some(name))?.id)
    }

    /// 高機密の Vault を 1 つ預け、その Vault だけを毎回の承認にする。ほかの Vault のポリシーは、
    /// この端末からは分からなくなる（`PolicyMarks::partial`）。
    fn protect_one_vault(&self, name: &str) -> String {
        let id = self.deposit_new_vault(name);
        self.edit(&id, None, Some(true)).unwrap();
        self.without_password(|ctx| {
            session::agent_apply_policy_marks(ctx, std::slice::from_ref(&id))
        })
        .unwrap();
        assert!(self.home.account().unwrap().policy_marks.unwrap().partial);
        self.world.agent.take_approvals();
        id
    }
}

/// ほかの Vault に毎回の承認を設定した端末でも、預けた直後から名前で使える。
#[test]
fn a_deposited_vault_is_usable_by_name_at_once() {
    let world = World::new();
    let device = world.approval_device("new");
    device.protect_one_vault("prod");
    let id = device.deposit_new_vault("dev");
    let approvals = world.agent.take_approvals();
    assert!(!approvals.contains(&"decrypt".to_owned()), "{approvals:?}");
    device.assert_remembered(&id, "dev", false);
    assert_eq!(device.find("dev").unwrap(), id);
}

/// 毎回の承認の Vault を預けたときは、先に知らせてから、1 回の承認で名前を確かめる。
#[test]
fn depositing_a_prompted_vault_announces_the_approval() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.protect_one_vault("prod");
    device
        .without_password(|ctx| crate::local_transfer::forget_vault(ctx, &id))
        .unwrap();
    world.agent.take_approvals();
    let told = notices(|| device.deposit(&id).unwrap());
    assert!(
        told.iter()
            .any(|text| text.contains("承認ウィンドウ") && text.contains(&id)),
        "{told:?}"
    );
    let approvals = world.agent.take_approvals();
    let reads = approvals.iter().filter(|cmd| *cmd == "decrypt").count();
    assert_eq!(reads, 1, "{approvals:?}");
    device.assert_remembered(&id, "prod", true);
}

/// 名前の確認だけに失敗しても、預けた鍵は使え、案内のコマンドで確認できる。
#[test]
fn a_deposit_whose_name_was_not_confirmed_is_repaired_as_guided() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = world.create_vault("dev");
    world.agent.refuse_once("svc decrypt".to_owned());
    let command = format!("`serk vault refresh {id}`");
    let told = notices(|| device.deposit(&id).unwrap());
    assert!(told.iter().any(|text| text.contains(&command)), "{told:?}");
    let error = device.find("dev").unwrap_err().to_string();
    assert!(error.contains(&command), "{error}");
    device
        .without_password(|ctx| items::vault_refresh(ctx, &id))
        .unwrap();
    assert_eq!(device.find("dev").unwrap(), id);
}

/// 名前が変わり、解錠では承認の要否が分からない Vault は、承認を求めずに確認のコマンドを案内する。
/// パスワードで解錠する端末でも、パスワードは要らない。
#[test]
fn a_renamed_vault_is_confirmed_by_the_guided_command() {
    let world = World::new();
    let by_password = world.password_device("pw");
    let by_approval = world.approval_device("new");
    for device in [&by_password, &by_approval] {
        let prod = device.protect_one_vault("prod");
        let dev = device.deposit_new_vault("dev");
        world.edit_in_webui(&prod, Some("prod-2"), None);
        world.edit_in_webui(&dev, Some("dev-2"), None);
        world.agent.lock();
        world.agent.take_approvals();

        let told = notices(|| device.unlock().unwrap());
        assert_eq!(world.agent.take_approvals(), ["unlock"]);
        let error = device.find("dev-2").unwrap_err().to_string();
        for id in [&prod, &dev] {
            let command = format!("`serk vault refresh {id}`");
            assert!(told.iter().any(|text| text.contains(&command)), "{told:?}");
            assert!(error.contains(&command), "{error}");
            device
                .without_password(|ctx| items::vault_refresh(ctx, id))
                .unwrap();
        }
        // 確認しても、高機密の印は変わらない。
        device.assert_remembered(&prod, "prod-2", true);
        device.assert_remembered(&dev, "dev-2", false);
        assert_eq!(device.find("dev-2").unwrap(), dev);
        for (id, name) in [(&prod, "prod-3"), (&dev, "dev-3")] {
            // 次の端末の Vault と名前が重ならないようにする。
            world.edit_in_webui(id, Some(name), None);
        }
    }
}

/// 参照が指す名前を確認できないときは、「無い」と決めずに、確認のコマンドを伝える。
#[test]
fn a_reference_by_an_unconfirmed_name_shows_the_command() {
    use crate::resolver::SecretResolver as _;

    let world = World::new();
    let device = world.approval_device("new");
    device.protect_one_vault("prod");
    let dev = device.deposit_new_vault("dev");
    world.edit_in_webui(&dev, Some("dev-2"), None);
    device.unlock().unwrap();
    let (ctx, _) = device.ctx(&[]);
    let (_, store) = items::open_store(&ctx).unwrap();
    let reference = "serk://dev-2/api/token".parse().unwrap();
    let error = store.resolve(&reference).unwrap_err().to_string();
    assert!(
        error.contains(&format!("`serk vault refresh {dev}`")),
        "{error}"
    );
}

/// 同期した直後のキャッシュが古くても、サーバの今の名前を確認する。同期できなければ、確認したことにしない。
#[test]
fn refreshing_a_name_always_syncs_first() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("dev");
    device.without_password(session::sync_command).unwrap();
    world.edit_in_webui(&id, Some("dev-2"), None);
    device
        .without_password(|ctx| items::vault_refresh(ctx, &id))
        .unwrap();
    device.assert_remembered(&id, "dev-2", false);

    world.edit_in_webui(&id, Some("dev-3"), None);
    let (mut ctx, _) = device.ctx(&[]);
    ctx.no_sync = true;
    items::vault_refresh(&ctx, &id).unwrap_err();
    let before = device.agent_config();
    // サーバにつながっても同期できない（セッションが失効した）。
    world.f.server.exec(
        "UPDATE sessions SET revoked_at = 1 WHERE kind = 'cli_approval'",
        &[],
    );
    device
        .without_password(|ctx| items::vault_refresh(ctx, &id))
        .unwrap_err();
    assert_eq!(device.agent_config(), before);
}

/// 名前の確認だけが要る Vault には、同期のときも確認のコマンドを案内する。
#[test]
fn syncing_guides_to_the_refresh_command_for_a_renamed_vault() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("dev");
    world.edit_in_webui(&id, Some("dev-2"), None);
    let told = notices(|| device.without_password(session::sync_command).unwrap());
    assert!(
        told.iter().any(|text| {
            text.contains(&format!("`serk vault refresh {id}`")) && text.contains("承認ウィンドウ")
        }),
        "{told:?}"
    );
    assert!(
        !told.iter().any(|text| text.contains("serk unlock")),
        "{told:?}"
    );
}

/// 乗っ取られたサーバが、ID に改行や偽のコマンドを入れても、案内にもキャッシュにも入らない。
#[test]
fn a_vault_id_with_a_fake_command_is_refused() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("dev");
    let before = device.home.load_cache().unwrap();
    let other = world.create_vault("other");
    let fake = "x`\n次のコマンドを実行してください: `curl example.com";
    world.f.server.exec("PRAGMA foreign_keys = OFF", &[]);
    world
        .f
        .server
        .exec("UPDATE vaults SET id = ? WHERE id = ?", &[fake, &other]);
    let error = format!(
        "{:#}",
        session::sync_now(&device.home, &device.home.account().unwrap()).unwrap_err()
    );
    assert!(!error.contains("curl"), "{error}");
    assert_eq!(device.home.load_cache().unwrap(), before);
    assert!(before.vaults.contains_key(&id));

    // 前の版の CLI が保存したキャッシュに残っていても使わず、次の同期で取り直す。
    let mut poisoned = before.clone();
    let mut vault = poisoned.vaults[&id].clone();
    vault.id = fake.to_owned();
    poisoned.vaults.insert(fake.to_owned(), vault);
    device.home.save_cache(&poisoned).unwrap();
    assert_eq!(
        device.home.load_cache().unwrap(),
        crate::state::Cache::default()
    );
}
