//! 高機密の印と毎回の承認（#364）。鍵の預け方によらず設定でき、守られていない Vault を見分けられること。

use super::*;
use crate::import::DefaultMatch;
use crate::import::onepassword::{Source, VaultMap, fake, import};

impl World {
    fn items(&self, id: &str) -> usize {
        self.f.server_state().items_in(id, false).count()
    }
}

impl Device<'_> {
    /// `serk agent set-policy --from-marks --vault <id>`。
    fn apply_marks(&self, id: &str) -> anyhow::Result<()> {
        self.without_password(|ctx| session::agent_apply_policy_marks(ctx, &[id.to_owned()]))
    }

    /// `serk agent status` に出る、印とポリシーの知らせ。
    fn status_lines(&self) -> String {
        let (ctx, _) = self.ctx(&[]);
        session::policy_drift_for_tests(&ctx).unwrap().join("\n")
    }

    fn import_bitwarden(&self, id: &str) -> anyhow::Result<()> {
        let path = self.home.dir().join("bitwarden.json");
        std::fs::write(&path, crate::import::SAMPLE).unwrap();
        self.without_password(|ctx| {
            crate::import::bitwarden(ctx, &path, Some(id), DefaultMatch::Other)
        })
    }

    fn import_env(&self, id: &str, title: &str) -> anyhow::Result<()> {
        let path = self.home.dir().join("import.env");
        std::fs::write(&path, "API_TOKEN=dummy\n").unwrap();
        self.without_password(|ctx| items::import_env(ctx, Some(id), title, Some(&path), &[]))
    }

    fn sync(&self) {
        session::sync_now(&self.home, &self.home.account().unwrap()).unwrap();
    }
}

/// 読むたびに承認が要る。
#[track_caller]
fn assert_prompts_every_time(device: &Device<'_>, id: &str) {
    for _ in 0..2 {
        device.world.agent.take_approvals();
        device.read(id, "api").unwrap();
        assert!(!device.world.agent.take_approvals().is_empty());
    }
}

fn marked_vault(device: &Device<'_>, id: &str) {
    device.write(id, "api").unwrap();
    device.world.edit_in_webui(id, None, Some(true));
    device.world.agent.take_approvals();
    device.read(id, "api").unwrap();
    assert!(
        device.world.agent.take_approvals().is_empty(),
        "印だけでは承認を求めない"
    );
    device.apply_marks(id).unwrap();
    assert_prompts_every_time(device, id);
}

/// パスワードを打っていない端末でも、Windows Hello の承認だけで設定できる（合格ライン）。
#[test]
fn marks_apply_on_a_device_without_a_password() {
    let world = World::new();
    let device = world.approval_device("new");
    let web = device.deposit_new_vault("web");
    marked_vault(&device, &web);
    let made = device.create_vault("made").unwrap();
    marked_vault(&device, &made);
    // 先に設定した Vault も、毎回の承認のまま。
    assert_prompts_every_time(&device, &web);
}

#[test]
fn marks_apply_on_a_device_with_password_deposited_keys() {
    let world = World::new();
    let password = world.create_vault("password");
    let both = world.create_vault("both");
    let device = world.password_device("password");
    marked_vault(&device, &password);
    device.deposit(&both).unwrap();
    marked_vault(&device, &both);
}

/// サービスが断った理由と Vault の ID が、そのまま利用者に届く。
#[test]
fn a_refusal_from_the_service_reaches_the_user() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.edit(&id, None, Some(true)).unwrap();
    let vault = world.vault(&id);
    let key = serk_core::local_transfer::web_vault_key_id(
        &device.home.account().unwrap().tag,
        &id,
        vault.generation,
        vault.key_epoch,
    );
    assert!(world.agent.service.remove_key(&key));
    device.link().unlock().unwrap();
    let text = format!("{:#}", device.apply_marks(&id).unwrap_err());
    assert!(
        text.contains(&format!("Vault {id}: ")) && text.contains("今の世代の鍵を預かっていません"),
        "{text}"
    );
    assert!(!text.contains("--rekey"), "{text}");
}

/// 承認を求める前に、対象の名前と ID を出す（承認の画面には ID しか出ないことがある）。
#[test]
fn the_target_is_shown_before_the_approval() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.edit(&id, None, Some(true)).unwrap();
    let shown = notices(|| device.apply_marks(&id).unwrap()).join("\n");
    assert!(shown.contains(&format!("web（{id}）")), "{shown}");
}

/// `serk agent status` は、守られていない Vault と、確かめられない Vault を分けて、ID と次の操作を出す。
#[test]
fn status_tells_which_vaults_may_be_unprotected() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    let other = device.deposit_new_vault("other");
    device.edit(&other, None, Some(false)).unwrap();
    device.edit(&id, None, Some(true)).unwrap();
    let command = format!("serk agent set-policy --from-marks --vault {id}");

    // ポリシーが無い：読める状態だと言い切る。
    let lines = device.status_lines();
    assert!(lines.contains("承認なしで読める状態です"), "{lines}");
    assert!(
        lines.contains(&format!("web（{id}）")) && lines.contains(&command),
        "{lines}"
    );
    assert!(!lines.contains(&other), "{lines}");

    // ほかの操作でポリシーが入った：確かめられない。
    device.prompt_every_time(&other);
    let lines = device.status_lines();
    assert!(lines.contains("守られていない可能性があります"), "{lines}");
    assert!(lines.contains(&command), "{lines}");

    device.apply_marks(&id).unwrap();
    assert_eq!(device.status_lines(), "");

    // 毎回の承認と控えた Vault の印が分からなくなっても、守られていないとは言わない。
    world.edit_in_webui(&id, Some("web-2"), None);
    device.sync();
    let lines = device.status_lines();
    assert!(
        !lines.is_empty() && !lines.contains("守られていない"),
        "{lines}"
    );

    // 印も承認も分からない Vault は、件数だけでなく ID を出す。
    world.edit_in_webui(&other, Some("other-2"), None);
    device.sync();
    let lines = device.status_lines();
    assert!(lines.contains("守られていない可能性があります"), "{lines}");
    assert!(lines.contains(&other), "{lines}");
}

/// 日常の書き込みは通し、毎回の承認を確かめられない高機密の Vault のときだけ警告する。
#[test]
fn writing_warns_until_the_vault_is_protected() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    let warned = |title: &str| {
        let shown = notices(|| device.write(&id, title).unwrap());
        shown
            .iter()
            .any(|text| text.contains("毎回の承認を確かめられません") && text.contains(&id))
    };
    assert!(!warned("plain"));
    world.edit_in_webui(&id, None, Some(true));
    assert!(warned("api"));
    let options = EditOptions {
        fields: vec![],
        generate: vec![],
        remove: vec![],
        title: None,
        kind: None,
        tags: Some(vec!["changed".into()]),
    };
    let edited = notices(|| {
        device
            .without_password(|ctx| items::item_edit(ctx, Some(&id), "api", &options))
            .unwrap();
    });
    assert!(
        edited
            .iter()
            .any(|text| text.contains("毎回の承認を確かめられません")),
        "{edited:?}"
    );
    device.apply_marks(&id).unwrap();
    assert!(!warned("protected"));
}

/// 高機密の Vault への取り込みは、毎回の承認を確かめられるまで、1 件も書き込まずに止まる。
#[test]
fn imports_wait_until_the_vault_is_protected() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    // この端末がまだ知らない印でも、確かめてから止まる。
    world.edit_in_webui(&id, None, Some(true));
    for result in [device.import_bitwarden(&id), device.import_env(&id, "env")] {
        let text = format!("{:#}", result.unwrap_err());
        assert!(
            text.contains(&format!("serk agent set-policy --from-marks --vault {id}")),
            "{text}"
        );
        assert_eq!(world.items(&id), 0);
    }

    device.apply_marks(&id).unwrap();
    device.import_env(&id, "env").unwrap();
    device.import_bitwarden(&id).unwrap();
    let imported = world.items(&id);
    assert!(imported > 1);

    // ほかの操作でポリシーが変わったら、また止まる。守られたままなら、承認なしで確かめ直せる。
    device.prompt_every_time(&id);
    device.import_env(&id, "env-2").unwrap_err();
    assert_eq!(world.items(&id), imported);
    device
        .link()
        .set_policy(
            &serde_json::json!({"vaults": {(&id): {"require_prompt_every_time": true}}})
                .to_string(),
            None,
        )
        .unwrap();
    world.agent.take_approvals();
    device.apply_marks(&id).unwrap();
    assert!(
        !world
            .agent
            .take_approvals()
            .contains(&"set_policy_from_marks".to_owned())
    );
    device.import_env(&id, "env-2").unwrap();
}

/// 印の無い Vault への取り込みは止めない。名前だけが変わっていても、印を確かめて通す。
#[test]
fn imports_into_an_unmarked_vault_are_not_stopped() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    device.import_env(&id, "env").unwrap();
    world.edit_in_webui(&id, Some("renamed"), None);
    device.import_bitwarden(&id).unwrap();
    // ほかの Vault にだけポリシーがある端末でも同じ。
    let other = device.deposit_new_vault("other");
    device.prompt_every_time(&other);
    device.import_env(&id, "env-2").unwrap();
}

/// 印を確かめられない Vault には取り込まない。
#[test]
fn imports_stop_when_the_mark_cannot_be_checked() {
    let world = World::new();
    let device = world.approval_device("new");
    let id = device.deposit_new_vault("web");
    let other = world.create_vault("other");
    let envelope = world.vault(&other).encrypted_metadata;
    world.put_metadata(&world.vault(&id), &envelope);
    let text = format!("{:#}", device.import_env(&id, "env").unwrap_err());
    assert!(
        text.contains("高機密の印を確かめられません") && text.contains(&id),
        "{text}"
    );
    assert_eq!(world.items(&id), 0);
}

/// 複数の Vault への取り込みは、最初の書き込みの前に、全部の対象を確かめる。
#[test]
fn an_import_into_several_vaults_checks_all_of_them_first() {
    let world = World::new();
    let device = world.approval_device("new");
    let plain = device.deposit_new_vault("plain");
    let marked = device.deposit_new_vault("marked");
    let also = device.deposit_new_vault("also");
    for id in [&marked, &also] {
        world.edit_in_webui(id, None, Some(true));
    }
    let op = fake::sample();
    let map = |from: &str, to: &str| VaultMap {
        from: from.into(),
        to: to.into(),
    };
    // 状態のフォルダには置かない（対応表の親フォルダは、取り込みが終わるまでロックされる）。
    let folder = world.f.dir.path().join("refs");
    std::fs::create_dir(&folder).unwrap();
    let table = folder.join("refs.tsv");
    let run = |maps: &[VaultMap]| {
        device.without_password(|ctx| {
            import(
                ctx,
                &Source::Op(&op),
                maps,
                Some(&table),
                false,
                DefaultMatch::Other,
            )
            .map(|_| ())
        })
    };

    let text = format!(
        "{:#}",
        run(&[map("Private", &plain), map("Work", &marked)]).unwrap_err()
    );
    assert!(text.contains(&marked) && !text.contains(&plain), "{text}");
    assert_eq!((world.items(&plain), world.items(&marked)), (0, 0));
    assert!(!table.exists());

    // 止める Vault が 2 つなら、まとめて知らせる。
    let text = format!(
        "{:#}",
        run(&[map("Private", &also), map("Work", &marked)]).unwrap_err()
    );
    assert!(text.contains(&marked) && text.contains(&also), "{text}");

    device.apply_marks(&marked).unwrap();
    run(&[map("Private", &plain), map("Work", &marked)]).unwrap();
    assert!(world.items(&plain) > 0 && world.items(&marked) > 0);
}

/// サービスを使わない端末（user モード）の取り込みと書き込みは変えない。
#[test]
fn user_mode_is_not_affected() {
    let world = World::new();
    let id = world.create_vault("dev");
    world.edit_in_webui(&id, None, Some(true));
    world.agent.use_user_mode();
    let device = world.password_device("user");
    let shown = notices(|| {
        device.write(&id, "api").unwrap();
        device.import_env(&id, "env").unwrap();
    });
    assert!(shown.is_empty(), "{shown:?}");
}
