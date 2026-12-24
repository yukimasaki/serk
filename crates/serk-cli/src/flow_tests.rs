//! 実際のサーバ（インメモリ DB）を相手にした通しのテスト。Codex レビューの指摘ごとに、
//! 直した部分を外すと落ちることを確かめている。

use crate::items::{self, EditOptions};
use crate::session::{self, LoginArgs};
use crate::state::Mode;
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted};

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

/// P1：削除・完全削除・ゴミ箱からの復元は、復号（読み取り）の承認だけでは進まず、
/// エージェントの書き込みの承認を求める。
#[test]
fn delete_and_restore_require_write_approval_from_the_agent() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("prod");
    let (iid, payload) = f.create_item(&vid, "db");
    let fake = f.use_fake_agent();
    fake.set_item(&iid, &payload);
    let ctx = f.ctx(Scripted::new(&[]));

    fake.deny(true);
    let err = items::item_delete(&ctx, Some(&vid), &iid, false).unwrap_err();
    assert!(
        format!("{err:#}").contains("承認されませんでした"),
        "{err:#}"
    );
    assert!(fake.log().iter().any(|l| l == &format!("authorize {iid}")));
    assert!(
        f.server_state()
            .item(&vid, &iid)
            .unwrap()
            .deleted_at
            .is_none()
    );

    fake.deny(false);
    items::item_delete(&ctx, Some(&vid), &iid, false).unwrap();
    assert!(
        f.server_state()
            .item(&vid, &iid)
            .unwrap()
            .deleted_at
            .is_some()
    );

    fake.deny(true);
    assert!(items::item_restore(&ctx, Some(&vid), &iid, None).is_err());
    assert!(
        f.server_state()
            .item(&vid, &iid)
            .unwrap()
            .deleted_at
            .is_some()
    );
    assert!(items::item_delete(&ctx, Some(&vid), &iid, true).is_err());
    assert!(f.server_state().item(&vid, &iid).is_some());

    fake.deny(false);
    items::item_restore(&ctx, Some(&vid), &iid, None).unwrap();
    assert!(
        f.server_state()
            .item(&vid, &iid)
            .unwrap()
            .deleted_at
            .is_none()
    );
}

#[test]
fn requiring_windows_hello_does_not_fall_back_to_a_password_prompt() {
    let f = Fixture::new(Mode::Keyring);
    let ctx = f.ctx(Scripted::new(&[]));
    let err = items::vault_create_with_approval(&ctx, "dev", "", false, true).unwrap_err();
    assert!(err.to_string().contains("Windows Hello"));
    assert!(f.server_state().vaults.is_empty());
}

/// P1：Vault が 1 つも無いアカウントで最初の Vault を作る前に、マスターパスワードを
/// サーバの認証で確かめる（誤った鍵でラップした Vault を作らない）。
#[test]
fn first_vault_is_not_created_with_a_wrong_password() {
    let mut f = Fixture::new(Mode::Keyring);
    let fake = f.use_fake_agent();
    let ctx = f.ctx(Scripted::new(&["wrong password"]));
    let err = items::vault_create(&ctx, "dev", "", false).unwrap_err();
    assert!(format!("{err:#}").contains("401"), "{err:#}");
    assert!(f.server_state().vaults.is_empty());

    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    items::vault_create(&ctx, "dev", "", false).unwrap();
    f.reload();
    let state = f.server_state();
    assert_eq!(state.vaults.len(), 1);
    // 正しい鍵でラップされている（別の端末でも取り出せる）。
    let v = state.vaults.values().next().unwrap();
    crate::keys::unwrap_vault_key_unchecked(&f.master, v).unwrap();
    // エージェントに鍵を預け、世代・版を控えた。
    let cfg = f.account.agent.clone().unwrap();
    assert!(cfg.stale_vaults(&state).is_empty());
    // 名前の一覧に高機密の印も入れた（#125）
    assert!(cfg.sealed_marks);
    assert!(fake.log().iter().any(|l| l.starts_with("store_key")));
}

/// P1：同じ状態のフォルダの複数のプロセスが、期限の切れたアクセストークンで同時に API を
/// 呼んでも、リフレッシュトークンの再利用でセッションが失効しない。
#[test]
fn concurrent_token_refresh_does_not_revoke_the_session() {
    let f = Fixture::new(Mode::Keyring);
    let mut s = f.home.load_session().unwrap().unwrap();
    s.access_expires_at = 0;
    f.home.save_session(&s).unwrap();
    let threads: Vec<_> = (0..6)
        .map(|_| {
            let home = f.home.clone();
            let account = f.account.clone();
            std::thread::spawn(move || {
                session::with_api(&home, &account, |api| api.sync(0, None)).map(|_| ())
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap().unwrap();
    }
    // 保存されたセッションで、まだ API を呼べる。
    session::with_api(&f.home, &f.account, |api| api.sync(0, None)).unwrap();
}

/// P2：WSL2 の `logout` のあと、ログインし直すまで `unlock` で鍵を戻せない。
#[test]
fn logout_blocks_unlock_and_decryption_until_login() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, payload) = f.create_item(&vid, "api");
    let fake = f.use_fake_agent();
    fake.set_item(&iid, &payload);
    let ctx = f.ctx(Scripted::new(&[]));
    session::logout(&ctx).unwrap();
    fake.clear_log();

    let err = session::unlock(&ctx, 60, false).unwrap_err();
    assert!(err.to_string().contains("serk login"), "{err:#}");
    let account = f.home.account().unwrap();
    assert!(session::open_keys(&ctx, &account).is_err());
    // エージェントには解錠も復号も頼んでいない。
    assert!(fake.log().is_empty(), "{:?}", fake.log());

    // ログインし直すと印が消える。
    let sk = crate::secret_key::format(&f.sk);
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(
        &ctx,
        LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: true,
            timeout: 60,
            recovery_code: false,
        },
    )
    .unwrap();
    assert!(!f.home.account().unwrap().logged_out);
}

/// #25：`logout` は、エージェントに預けたこのアカウントの鍵（`<識別子>:` で始まるもの）を消させ、
/// 端末鍵で暗号化した控えと預けた Vault の記録も消す。ログアウトの印も残す。
#[test]
fn logout_forgets_agent_keys_of_the_account() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let fake = f.use_fake_agent();
    fake.flag("unlocked-user", true);
    fake.clear_log();
    let ctx = f.ctx(Scripted::new(&[]));
    session::logout(&ctx).unwrap();
    let account = f.home.account().unwrap();
    let log = fake.log();
    // 解錠中に端末鍵も含めて消してからロックする（端末鍵は解錠中にしか消せない）
    assert_eq!(log[0], format!("forget_keys {}:", account.tag), "{log:?}");
    assert_eq!(log[1].trim(), "lock", "{log:?}");
    // 鍵を消すときには、ログアウトの印と控えの消去がもう保存されている
    let at_forget: serde_json::Value =
        serde_json::from_slice(&std::fs::read(fake.dir.join("account-at-forget.json")).unwrap())
            .unwrap();
    assert_eq!(at_forget["logged_out"], true, "{at_forget}");
    assert!(
        at_forget["agent"]["sealed_secret_key"].is_null(),
        "{at_forget}"
    );
    assert!(account.logged_out);
    let cfg = account.agent.unwrap();
    assert!(cfg.sealed_secret_key.is_none());
    assert!(cfg.sealed_vault_names.is_none());
    assert!(cfg.stored.is_empty());
}

/// #84：`serk agent set-policy` は、user モードでは送らずに断り、64 KiB を超える・形の違うファイルは
/// エージェントに送る前に断る。サービスモードでは本文を送り、適用した版番号を出す。
#[test]
fn set_policy_checks_the_file_and_the_mode_before_sending() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let fake = f.use_fake_agent();
    let ctx = f.ctx(Scripted::new(&[]));
    let path = f.dir.path().join("policy.json");
    let sent = || {
        fake.log()
            .iter()
            .filter(|l| l.starts_with("set_policy"))
            .count()
    };

    // サービスが登録されていなければ、ブリッジを起動せずに断る
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();
    let e = session::agent_set_policy(&ctx, &path, None).unwrap_err();
    assert!(format!("{e:#}").contains("サービスモード"), "{e:#}");
    assert!(fake.log().is_empty());

    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let mut big = br#"{"vaults":{}}"#.to_vec();
    big.resize(crate::agent::MAX_POLICY_LEN + 1, b' ');
    std::fs::write(&path, &big).unwrap();
    let e = session::agent_set_policy(&ctx, &path, None).unwrap_err();
    assert!(format!("{e:#}").contains("大きすぎます"), "{e:#}");
    std::fs::write(&path, br#"{"valuts":{}}"#).unwrap();
    assert!(session::agent_set_policy(&ctx, &path, None).is_err());
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();
    assert!(session::agent_set_policy(&ctx, &path, Some(0)).is_err());
    assert_eq!(sent(), 0);

    session::agent_set_policy(&ctx, &path, Some(2)).unwrap();
    assert_eq!(sent(), 1);
    // ping を挟まずに set_policy だけを送る
    assert!(!fake.log().iter().any(|l| l.starts_with("ping")));

    // account.json を見ない：鍵束の方式のアカウントでも、ログインしていなくても送る
    let mut account = f.home.account().unwrap();
    account.mode = Mode::Keyring;
    account.agent = None;
    f.home.save_account(&account).unwrap();
    session::agent_set_policy(&ctx, &path, None).unwrap();
    assert_eq!(sent(), 2);
    std::fs::remove_file(f.home.dir().join("account.json")).unwrap();
    assert!(f.home.load_account().unwrap().is_none());
    session::agent_set_policy(&ctx, &path, None).unwrap();
    assert_eq!(sent(), 3);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #42：user モードのエージェントに鍵を預けたあとでサービスが登録された端末では、logout の後始末が
/// サービスだけでなく、user モードのエージェントにも鍵の削除とロックを送る。サービスモードで
/// ログインしたアカウントでは、user モードには送らない。
#[test]
fn keys_deposited_before_the_service_are_also_forgotten_in_user_mode() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let fake = f.use_fake_agent();
    // ロック中は、残った鍵を見分けるために同じ要求をもう一度送るので、解錠中にして数える
    fake.flag("unlocked-user", true);
    fake.flag("unlocked-svc", true);
    let ctx = f.ctx(Scripted::new(&[]));
    // 代わりのブリッジは --service を見ないので、同じブリッジがサービスと user モードの両方を務める
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let account = f.home.account().unwrap();
    let got = session::forget_agent_keys(&ctx, &account);
    assert!(got.left.is_empty(), "{got:?}");
    assert_eq!(
        got.forgotten.forgotten, 4,
        "サービスと user モードで 2 件ずつ"
    );
    let forgets = |log: &[String]| log.iter().filter(|l| l.starts_with("forget_keys")).count();
    assert_eq!(forgets(&fake.log()), 2);

    // サービスモードでログインしたアカウントなら、user モードには送らない
    let mut account = account;
    account.agent.as_mut().unwrap().user_mode_keys = false;
    session::forget_agent_keys(&ctx, &account);
    assert_eq!(forgets(&fake.log()), 3);

    // serk lock も、user モードのエージェントをロックする
    let locks = |log: &[String]| log.iter().filter(|l| l.starts_with("lock")).count();
    session::lock(&ctx).unwrap();
    assert_eq!(locks(&fake.log()), 2);

    // logout で両方から鍵を消せたら、user モードの記録を消し、次からは送らない
    session::logout(&ctx).unwrap();
    let account = f.home.account().unwrap();
    assert!(!account.agent.as_ref().unwrap().user_mode_keys);
    fake.flag("unlocked-svc", true);
    let before = forgets(&fake.log());
    session::forget_agent_keys(&ctx, &account);
    assert_eq!(forgets(&fake.log()), before + 1);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #25：エージェントが動いていない・古い・承認されないときは、消せなかった理由を返し、
/// `logout` と `purge` は止まらない（ログアウトの印で解錠を止める）。
#[test]
fn agent_keys_that_cannot_be_forgotten_are_reported() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let fake = f.use_fake_agent();
    let ctx = f.ctx(Scripted::new(&[]));
    let account = f.home.account().unwrap();

    fake.flag("down", true);
    let e = format!("{:?}", session::forget_agent_keys(&ctx, &account).left);
    assert!(e.contains("動いていない"), "{e}");
    fake.flag("down", false);

    fake.flag("old", true);
    let e = format!("{:?}", session::forget_agent_keys(&ctx, &account).left);
    assert!(e.contains("古く"), "{e}");
    fake.flag("old", false);

    let got = session::forget_agent_keys(&ctx, &account);
    assert!(got.left.is_empty(), "{got:?}");
    assert_eq!(got.forgotten.forgotten, 2);
    assert!(got.forgotten.was_locked);

    // 動いていなくても、logout は印を残して終わり、purge はファイルを消して終わる
    fake.flag("down", true);
    session::logout(&ctx).unwrap();
    assert!(f.home.account().unwrap().logged_out);
    let (_, failed, problems) = session::purge_steps(&ctx, true).unwrap();
    assert!(failed.is_empty());
    assert!(f.home.load_account().unwrap().is_none());
    // account.json を消したあとでも、案内の識別子でこのアカウントの鍵だけを消せる
    let hint = format!("`serk agent forget {} --user-mode`", account.tag);
    assert!(problems.iter().any(|p| p.contains(&hint)), "{problems:?}");
    fake.flag("down", false);
    fake.clear_log();
    let mut link = crate::agent::Link::new(fake.script.clone(), None, Default::default());
    let got = session::forget_tag_keys(&mut link, &account.tag).unwrap();
    assert_eq!(got.forgotten, 2);
    assert_eq!(fake.log(), vec![format!("forget_keys {}:", account.tag)]);
    // 識別子でないものは断る（ほかのアカウントの鍵までまとめて消させない）
    for bad in ["", "zz", "a:b"] {
        assert!(
            session::agent_forget(&ctx, Some(bad), false).is_err(),
            "{bad}"
        );
    }
}

/// P2：Secret Key は登録の前に制御端末だけに出し、表示できなかったり控えを確かめられなかったり
/// したら登録しない。
#[test]
fn register_shows_and_confirms_the_secret_key_before_registering() {
    let server = crate::testing::TestServer::start();
    let dir = crate::testing::TempDir::new();
    let args = || LoginArgs {
        server: server.url.clone(),
        email: Some(EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 60,
        recovery_code: false,
    };
    let ctx_with = |p: std::rc::Rc<Scripted>| session::Ctx {
        home: crate::state::Home::new(dir.path().join("home")),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(p),
    };

    // 表示できない（端末が無い）なら、登録しない。
    let mut p = Scripted::new(&[PASSWORD, PASSWORD, "unused"]);
    std::rc::Rc::get_mut(&mut p).unwrap().fail_show = true;
    let err = session::register(&ctx_with(p), args()).unwrap_err();
    assert!(format!("{err:#}").contains("表示できなかった"), "{err:#}");

    // 控えた Secret Key が表示したものと違えば、登録しない。
    let p = Scripted::new(&[PASSWORD, PASSWORD, "AAAAA-AAAAA-AAAAA-AAAAA-AAAAA-A"]);
    let err = session::register(&ctx_with(p.clone()), args()).unwrap_err();
    assert!(err.to_string().contains("違う"), "{err:#}");
    assert_eq!(p.shown.borrow().len(), 1);

    // どちらの場合もサーバには登録されていない（同じメールアドレスで登録できる）。
    let mut salt = vec![0u8; 16];
    getrandom::getrandom(&mut salt).unwrap();
    let kdf = crate::state::KdfDto {
        memory_kib: 64,
        iterations: 1,
        parallelism: 1,
        salt: {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&salt)
        },
    };
    crate::api::Client::new(&server.url)
        .register(
            EMAIL,
            &kdf,
            None,
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            None,
        )
        .unwrap();
}

/// #155：登録を閉じたサーバでは、パスワードを聞く前、Secret Key を作って出す前に止める。
#[test]
fn register_stops_before_the_secret_key_when_signups_are_closed() {
    let mut settings = serk_server::config::Settings::for_tests();
    settings.signups_allowed = false;
    let server = crate::testing::TestServer::start_with(settings);
    let dir = crate::testing::TempDir::new();
    let p = Scripted::new(&[]);
    let ctx = session::Ctx {
        home: crate::state::Home::new(dir.path().join("home")),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(p.clone()),
    };
    let args = LoginArgs {
        server: server.url.clone(),
        email: Some(EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 60,
        recovery_code: false,
    };
    let err = session::register(&ctx, args).unwrap_err();
    assert!(
        format!("{err:#}").contains("登録を受け付けていません"),
        "{err:#}"
    );
    assert!(p.shown.borrow().is_empty());
    assert_eq!(server.scalar("SELECT COUNT(*) FROM users"), 0);
}

/// #155：招待制のサーバでは、招待コードを聞いて確かめてから Secret Key を作り、同じコードで登録する。
/// 無効なコードなら、パスワードを聞く前、Secret Key を作って出す前に止める。
#[test]
fn register_asks_for_an_invite_code_on_invite_only_servers() {
    let mut settings = serk_server::config::Settings::for_tests();
    settings.invite_only = true;
    let server = crate::testing::TestServer::start_with(settings);
    let dir = crate::testing::TempDir::new();
    let args = || LoginArgs {
        server: server.url.clone(),
        email: Some(EMAIL.into()),
        device_name: None,
        no_agent: true,
        timeout: 60,
        recovery_code: false,
    };
    let ctx_with = |p: std::rc::Rc<Scripted>| session::Ctx {
        home: crate::state::Home::new(dir.path().join("home")),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(p),
    };

    let p = Scripted::new(&["AAAA-AAAA-AAAA-AAAA"]);
    let err = session::register(&ctx_with(p.clone()), args()).unwrap_err();
    assert!(
        format!("{err:#}").contains("招待コードが正しくありません"),
        "{err:#}"
    );
    assert!(p.shown.borrow().is_empty());

    // ほかのメールアドレスに宛てた招待も、同じく断る。
    let other = server.invite(Some("other@example.com"));
    let p = Scripted::new(&[other.as_str()]);
    let err = session::register(&ctx_with(p.clone()), args()).unwrap_err();
    assert!(
        format!("{err:#}").contains("招待コードが正しくありません"),
        "{err:#}"
    );
    assert_eq!(server.scalar("SELECT COUNT(*) FROM users"), 0);

    // 有効なコードなら登録でき、コードは使用済みになる。Secret Key を控えた入力は、表示したものを返す。
    let code = server.invite(None);
    let p = Scripted::new(&[code.as_str(), PASSWORD, PASSWORD]);
    p.echo_shown_secret_key.set(true);
    session::register(&ctx_with(p), args()).unwrap();
    assert_eq!(server.scalar("SELECT COUNT(*) FROM users"), 1);
    assert_eq!(
        server.scalar("SELECT COUNT(*) FROM invites WHERE used_at IS NOT NULL"),
        1
    );
}

/// P2：`item edit` で、同じ Vault の別のアイテムのタイトルには変えられない。
#[test]
fn edit_refuses_a_title_used_by_another_item() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.create_item(&vid, "a");
    let (b, _) = f.create_item(&vid, "b");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let opts = EditOptions {
        title: Some("a".into()),
        ..no_edit()
    };
    let err = items::item_edit(&ctx, Some(&vid), &b, &opts).unwrap_err();
    assert!(err.to_string().contains("同じタイトル"), "{err:#}");
    let state = f.server_state();
    let mut keys = crate::keys::Keys::Local(crate::keys::LocalKeys::new(f.master.clone()));
    let item = state.item(&vid, &b).unwrap();
    let p = keys
        .decrypt_item(
            &state.vaults[&vid],
            &b,
            u64::try_from(item.revision).unwrap(),
            &item.encrypted_payload,
        )
        .unwrap();
    assert_eq!(p.title, "b");

    // 自分と同じタイトル以外への変更は通る。
    let opts = EditOptions {
        title: Some("c".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &b, &opts).unwrap();
}

/// P2：`purge` は、`session.json` と `account.json` が壊れていても、ファイルを消す。
#[test]
fn purge_removes_files_even_when_they_are_corrupt() {
    let f = Fixture::new(Mode::Keyring);
    for name in ["account.json", "session.json"] {
        std::fs::write(f.home.dir().join(name), "{broken").unwrap();
    }
    let ctx = f.ctx(Scripted::new(&[]));
    session::purge(&ctx, true).unwrap();
    assert!(!f.home.dir().exists());
}

/// 2 回目のレビューの P2：Vault は、エージェントの書き込みの承認を得てからサーバに作る。
#[test]
fn vault_is_created_only_after_the_agent_approves_the_write() {
    let mut f = Fixture::new(Mode::Keyring);
    let fake = f.use_fake_agent();
    fake.deny(true);
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let err = items::vault_create(&ctx, "prod", "", false).unwrap_err();
    assert!(
        format!("{err:#}").contains("承認されませんでした"),
        "{err:#}"
    );
    assert!(f.server_state().vaults.is_empty());
    assert!(fake.log().iter().any(|l| l.starts_with("authorize")));
    // 承認より先にパスワードを聞いていない。
    fake.deny(false);
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    items::vault_create(&ctx, "prod", "", false).unwrap();
    assert_eq!(f.server_state().vaults.len(), 1);
}

/// 2 回目のレビューの P2：キャッシュの読み込みから保存までを、状態のフォルダのロックで直列にする。
#[test]
fn sync_waits_for_the_cache_lock() {
    let f = Fixture::new(Mode::Keyring);
    let guard = f.home.lock_cache().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let home = f.home.clone();
    let account = f.account.clone();
    let t = std::thread::spawn(move || {
        let r = session::sync_now(&home, &account).map(|_| ());
        tx.send(()).unwrap();
        r
    });
    // ほかの処理がロックを持つあいだは、読み込みも保存もしない。
    assert!(
        rx.recv_timeout(std::time::Duration::from_millis(500))
            .is_err()
    );
    drop(guard);
    rx.recv_timeout(std::time::Duration::from_secs(10)).unwrap();
    t.join().unwrap().unwrap();
}

/// どの要求にも `reply` の応答を返すサーバを立てる（プロキシの障害など）。`forward` があれば、本文を
/// そのサーバの `/auth/refresh` に渡してから返す（サーバに届いたあとで応答だけが失われた）。
fn serve_failure(
    status: u16,
    body: &'static str,
    forward: Option<String>,
) -> (tokio::runtime::Runtime, String) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let url = rt.block_on(async move {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = axum::Router::new().fallback(move |request: String| {
            let forward = forward.clone();
            async move {
                if let Some(server) = forward {
                    tokio::task::spawn_blocking(move || {
                        ureq::post(format!("{server}/api/v1/auth/refresh"))
                            .content_type("application/json")
                            .send(request)
                            .unwrap();
                    })
                    .await
                    .unwrap();
                }
                (axum::http::StatusCode::from_u16(status).unwrap(), body)
            }
        });
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    });
    (rt, url)
}

/// #343：トークンを取り替えられたか分からない失敗では、セッションを消さず、次の実行で続けられる。
/// サーバが取り替えたあとで応答だけが失われたときも同じ。
#[test]
fn failed_refresh_keeps_the_session() {
    let f = Fixture::new(Mode::Keyring);
    let expire = || {
        let mut s = f.home.load_session().unwrap().unwrap();
        s.access_expires_at = 0;
        f.home.save_session(&s).unwrap();
        s.refresh_token
    };
    let try_with = |url: &str| {
        let before = expire();
        let client = crate::api::Client::new(url);
        session::with_api_client(&f.home, &client, |api| api.sync(0, None)).unwrap_err();
        let kept = f.home.load_session().unwrap().unwrap();
        assert_eq!(*kept.refresh_token, *before);
        session::with_api(&f.home, &f.account, |api| api.sync(0, None)).unwrap();
        let next = f.home.load_session().unwrap().unwrap();
        assert_ne!(*next.refresh_token, *before);
    };
    // つながらない
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    try_with(&format!("http://127.0.0.1:{port}"));
    for (status, body) in [
        (500, r#"{"error":"internal"}"#),
        (429, r#"{"error":"rate_limited"}"#),
        (502, "<html>502</html>"),
        (200, "<html>200</html>"),
    ] {
        let (_rt, url) = serve_failure(status, body, None);
        try_with(&url);
        let (_rt, url) = serve_failure(status, body, Some(f.server.url.clone()));
        try_with(&url);
    }
}

/// `save_session` を 1 回だけ失敗させる保存先。
struct FailsOnce<'a>(&'a crate::state::Home, std::cell::Cell<bool>);

impl crate::api::SessionStore for FailsOnce<'_> {
    fn lock_session(&self) -> Result<Box<dyn std::any::Any>, String> {
        crate::api::SessionStore::lock_session(self.0)
    }

    fn load_session(&self) -> Result<Option<crate::state::Session>, String> {
        crate::api::SessionStore::load_session(self.0)
    }

    fn save_session(&self, session: &crate::state::Session) -> Result<(), String> {
        if !self.1.replace(true) {
            return Err("disk full".into());
        }
        crate::api::SessionStore::save_session(self.0, session)
    }
}

/// #343：取り替えたトークンを保存できなければ使わない。続けて呼んでも、保存していないトークンが使われて
/// ディスクのリフレッシュトークンが使用済みになることはない。
#[test]
fn refreshed_tokens_are_not_used_before_they_are_saved() {
    let f = Fixture::new(Mode::Keyring);
    let mut session = f.home.load_session().unwrap().unwrap();
    session.access_expires_at = 0;
    f.home.save_session(&session).unwrap();
    let store = FailsOnce(&f.home, std::cell::Cell::new(false));
    let client = crate::api::Client::new(&f.account.server);
    let mut api = crate::api::Authed::with_store(&client, session, &store);
    let err = api.sync(0, None).err().unwrap();
    assert!(matches!(err, crate::api::ApiError::Local(_)), "{err}");
    assert!(!api.refreshed);
    api.sync(0, None).unwrap();
    // ディスクのセッションで、続けて取り替えられる。
    let mut disk = f.home.load_session().unwrap().unwrap();
    disk.access_expires_at = 0;
    f.home.save_session(&disk).unwrap();
    session::with_api(&f.home, &f.account, |api| api.sync(0, None)).unwrap();
}

/// 2 回目のレビューの P2：ほかのプロセスが `session.json` を消したあと、手元に読み込んであった
/// セッションのトークンを取り替えて、ファイルを作り直さない。
#[test]
fn refresh_does_not_resurrect_a_removed_session() {
    let f = Fixture::new(Mode::Keyring);
    let mut session = f.home.load_session().unwrap().unwrap();
    session.access_expires_at = 0;
    assert!(f.home.remove_session().unwrap());
    let client = crate::api::Client::new(&f.account.server);
    let mut api = crate::api::Authed::with_store(&client, session, &f.home);
    let err = api.sync(0, None).err().unwrap();
    assert!(matches!(err, crate::api::ApiError::SessionExpired), "{err}");
    assert!(f.home.load_session().unwrap().is_none());
}

/// 2 回目のレビューの P2：ゴミ箱からの復元と、改名前の版への復元でも、タイトルの重なりを断る。
#[test]
fn restore_refuses_titles_that_are_now_taken() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (old, _) = f.create_item(&vid, "api");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    items::item_delete(&ctx, Some(&vid), &old, false).unwrap();
    f.create_item(&vid, "api");
    let err = items::item_restore(&ctx, Some(&vid), &old, None).unwrap_err();
    assert!(err.to_string().contains("同じタイトル"), "{err:#}");
    assert!(
        f.server_state()
            .item(&vid, &old)
            .unwrap()
            .deleted_at
            .is_some()
    );

    // 改名する前の版に戻すと、別のアイテムと重なる。
    let (b, _) = f.create_item(&vid, "db");
    let rename = EditOptions {
        title: Some("db2".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &b, &rename).unwrap();
    f.create_item(&vid, "db");
    let before = f.server_state().item(&vid, &b).unwrap().version;
    let rev = {
        let r = session::with_api(&f.home, &f.account, |api| api.revisions(&vid, &b)).unwrap();
        r[0].revision_number
    };
    let err = items::item_restore(&ctx, Some(&vid), &b, Some(rev)).unwrap_err();
    assert!(err.to_string().contains("同じタイトル"), "{err:#}");
    assert_eq!(f.server_state().item(&vid, &b).unwrap().version, before);
}

/// #14：サーバが現行のアイテムを古い版に戻したら、クライアントは受け取りを断る。
#[test]
fn rolled_back_items_are_refused() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let v1 = f.server_state().item(&vid, &iid).unwrap().clone();
    assert_eq!(v1.revision, 1);
    let opts = EditOptions {
        title: Some("db2".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &iid, &opts).unwrap();
    assert_eq!(f.server_state().item(&vid, &iid).unwrap().revision, 2);

    // 同期で取り直させるため、変更の番号を進める。
    let bump = "UPDATE items SET version = (SELECT sync_seq + 1 FROM users) WHERE id = ?";
    let bump_user = "UPDATE users SET sync_seq = sync_seq + 1";

    // 1. 版番号 1 の暗号文を、版番号 2 のまま現行として返す：復号（AAD）で断る。
    f.server.exec(
        "UPDATE items SET encrypted_payload = ? WHERE id = ?",
        &[&v1.encrypted_payload, &iid],
    );
    f.server.exec(bump, &[&iid]);
    f.server.exec(bump_user, &[]);
    session::sync_now(&f.home, &f.account).unwrap();
    let (_, store) = items::open_store(&ctx).unwrap();
    let v = store.vault(Some(&vid)).unwrap();
    let Err(err) = store.item(&v, &iid, false) else {
        panic!("巻き戻した暗号文を復号した");
    };
    assert!(format!("{err:#}").contains("巻き戻し"), "{err:#}");

    // 2. 版番号 1 の中身を、版番号 1 のまま返す：同期で断り、キャッシュは版番号 2 のまま。
    f.server
        .exec("UPDATE items SET revision = 1 WHERE id = ?", &[&iid]);
    f.server.exec(bump, &[&iid]);
    f.server.exec(bump_user, &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("巻き戻し"), "{err:#}");
    assert_eq!(
        f.home
            .load_cache()
            .unwrap()
            .item(&vid, &iid)
            .unwrap()
            .revision,
        2
    );
}

/// #14（Codex レビュー P1）：サーバの DB を更新前のバックアップに戻して 410 になっても、
/// 全件再同期で確認済みの版番号より古い版を受け取らない。
#[test]
fn full_resync_after_410_still_refuses_rolled_back_items() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    let v1 = f.server_state().item(&vid, &iid).unwrap().clone();
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let opts = EditOptions {
        title: Some("db2".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &iid, &opts).unwrap();
    let latest = f.server_state();
    assert_eq!(latest.item(&vid, &iid).unwrap().revision, 2);

    // 版番号 1 のころのバックアップに戻したことにする：中身と版番号を戻し、同期カウンタを
    // 手元のカーソルより小さくする（サーバは 410 を返す）。
    f.server.exec(
        "UPDATE items SET encrypted_payload = ?, revision = 1, version = 1 WHERE id = ?",
        &[&v1.encrypted_payload, &iid],
    );
    f.server.exec("UPDATE vaults SET sync_cursor = 1", &[]);
    f.server.exec("UPDATE users SET sync_seq = 1", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("巻き戻し"), "{err:#}");
    // キャッシュは前の同期の状態（版番号 2）のまま。
    let cache = f.home.load_cache().unwrap();
    assert_eq!(cache.item(&vid, &iid).unwrap().revision, 2);
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .get(&vid, &iid)
            .unwrap()
            .revision,
        2
    );
}

/// #14（2 回目のレビュー P1）：更新の応答で確認済みの版番号を進め、同期とは別に保存する。
/// 更新のあとの同期に失敗しても、そのあとサーバが更新前に戻れば断る。
#[test]
fn update_response_raises_the_known_revision_without_sync() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    session::sync_now(&f.home, &f.account).unwrap();
    let before = f.home.load_cache().unwrap();
    let v1 = before.item(&vid, &iid).unwrap().clone();
    let opts = EditOptions {
        title: Some("db2".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &iid, &opts).unwrap();
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .get(&vid, &iid)
            .unwrap()
            .revision,
        2
    );

    // 更新のあとの同期が届かなかったことにする（キャッシュは更新前のまま）。
    f.home.save_cache(&before).unwrap();
    // サーバが更新前（版番号 1）に戻る。
    f.server.exec(
        "UPDATE items SET encrypted_payload = ?, revision = 1, \
         version = (SELECT sync_seq + 1 FROM users) WHERE id = ?",
        &[&v1.encrypted_payload, &iid],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("巻き戻し"), "{err:#}");
}

/// #14（2 回目のレビュー P1）：ゴミ箱への移動の応答の版番号も、確かめた版番号と照らし合わせる。
#[test]
fn trash_response_with_another_revision_is_refused() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    // 同期のあとで、サーバの版番号だけを書き換える（同期の変更番号は進めない）。
    session::sync_now(&f.home, &f.account).unwrap();
    f.server
        .exec("UPDATE items SET revision = 0 WHERE id = ?", &[&iid]);
    let err = items::item_delete(&ctx, Some(&vid), &iid, false).unwrap_err();
    assert!(format!("{err:#}").contains("巻き戻し"), "{err:#}");
}

/// #14（2 回目のレビュー P2）：表示する版は中身の版番号で、履歴と `--revision` の番号と同じ。
#[test]
fn shown_revisions_match_history_and_restore() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item_with_fields(
        &vid,
        "db",
        vec![
            ("username", "dummy-private-text", serk_core::FieldType::Text),
            (
                "endpoint",
                "https://example.com/dummy-private-path",
                serk_core::FieldType::Url,
            ),
            (
                "password",
                "dummy-private-password",
                serk_core::FieldType::Hidden,
            ),
        ]
        .into_iter()
        .map(|(name, value, field_type)| serk_core::Field {
            name: name.into(),
            value: value.into(),
            field_type,
            protected: false,
            extra: Default::default(),
        })
        .collect(),
    );
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    for t in ["db2", "db3"] {
        let opts = EditOptions {
            title: Some(t.into()),
            ..no_edit()
        };
        items::item_edit(&ctx, Some(&vid), &iid, &opts).unwrap();
    }
    let state = f.server_state();
    let item = state.item(&vid, &iid).unwrap();
    // 同期の変更番号（version）と中身の版番号（revision）は違う値になっている。
    assert_eq!(item.revision, 3);
    assert_ne!(item.version, item.revision);

    let mut out = Vec::new();
    let opts = items::GetOptions {
        field_names: false,
        field: None,
        reveal: false,
        include_deleted: false,
        otp: false,
    };
    items::item_get_to(&mut out, &ctx, Some(&vid), &iid, &opts).unwrap();
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.contains("バージョン:  3\n"), "{shown}");

    let mut out = Vec::new();
    let opts = items::GetOptions {
        field_names: true,
        ..opts
    };
    items::item_get_to(&mut out, &ctx, Some(&vid), &iid, &opts).unwrap();
    let shown = String::from_utf8(out).unwrap();
    assert_eq!(shown, "フィールド: username, endpoint, password\n");

    let mut out = Vec::new();
    items::item_history_to(&mut out, &ctx, Some(&vid), &iid).unwrap();
    let history = String::from_utf8(out).unwrap();
    let numbers: Vec<&str> = history
        .lines()
        .map(|l| l.split('\t').nth(1).unwrap())
        .collect();
    assert_eq!(
        numbers,
        ["バージョン 3", "バージョン 2", "バージョン 1"],
        "{history}"
    );

    // 履歴に出た番号を、そのまま --revision に渡せる。
    items::item_restore(&ctx, Some(&vid), &iid, Some(1)).unwrap();
    assert_eq!(f.server_state().item(&vid, &iid).unwrap().revision, 4);
}

/// #16：`vault rotate-key` で、現行と履歴が新しい鍵の暗号文だけになり、ほかの端末
/// （ローテーションの前のキャッシュを持つ端末）が差分同期で追従する。
#[test]
fn rotate_key_reencrypts_items_and_other_devices_follow() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (a, _) = f.create_item(&vid, "a");
    let (b, _) = f.create_item(&vid, "b");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let opts = EditOptions {
        title: Some("b2".into()),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&vid), &b, &opts).unwrap();
    let before = f.server_state();
    let old_vault = before.vaults[&vid].clone();
    let old_key = crate::keys::unwrap_vault_key_unchecked(&f.master, &old_vault).unwrap();

    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    let after = f.server_state();
    let v = &after.vaults[&vid];
    assert_eq!(v.key_epoch, 2);
    assert_ne!(v.wrapped_key, old_vault.wrapped_key);
    // 古い鍵では、どのアイテムも読めない。
    for id in [&a, &b] {
        let item = after.item(&vid, id).unwrap();
        let env: serk_core::Envelope = item.encrypted_payload.parse().unwrap();
        let rev = u64::try_from(item.revision).unwrap();
        assert!(serk_core::decrypt_item(&old_key, &vid, id, rev, &env).is_err());
    }
    // 確認済みの鍵の世代が進む。
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .vault_epoch(&vid)
            .unwrap()
            .revision,
        2
    );

    // ローテーションの前のキャッシュを持つ端末が同期すると、新しい鍵で読める。履歴も読める。
    f.home.save_cache(&before).unwrap();
    session::sync_now(&f.home, &f.account).unwrap();
    let mut out = Vec::new();
    items::item_history_to(&mut out, &ctx, Some(&vid), &b).unwrap();
    let history = String::from_utf8(out).unwrap();
    assert!(history.contains("タイトル: b"), "{history}");
    let mut out = Vec::new();
    let get = items::GetOptions {
        field_names: false,
        field: None,
        reveal: false,
        include_deleted: false,
        otp: false,
    };
    items::item_get_to(&mut out, &ctx, Some(&vid), &a, &get).unwrap();
    assert!(String::from_utf8(out).unwrap().contains("タイトル:    a"));
}

/// #16：途中で止まったローテーションを、保留中の鍵で続きから行う。`--abort` で取りやめる。
#[test]
fn rotate_key_resumes_with_the_pending_key_and_can_be_aborted() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.create_item(&vid, "a");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let v = f.server_state().vaults[&vid].clone();
    // 別の実行が始めたまま止まった（新しい鍵をラップして始めただけ）。
    let pending = serk_core::generate_vault_key().unwrap();
    let wrapped = serk_core::wrap_vault_key(&f.master, &vid, 2, &pending).unwrap();
    let old = crate::keys::unwrap_vault_key_unchecked(&f.master, &v).unwrap();
    let meta: serk_core::Envelope = v.encrypted_metadata.parse().unwrap();
    let meta = serk_core::decrypt_vault_metadata(&old, &vid, &meta).unwrap();
    let meta = serk_core::encrypt_vault_metadata(&pending, &vid, &meta).unwrap();
    session::with_api(&f.home, &f.account, |api| {
        api.begin_rotation(
            &vid,
            v.version,
            2,
            &wrapped.to_string(),
            &meta.to_string(),
            &crate::testing::V1_GEN0,
        )
    })
    .unwrap();

    // 取りやめると、保留中のものは残らない。
    items::vault_rotate_key(&ctx, &vid, true).unwrap();
    let none = session::with_api(&f.home, &f.account, |api| api.rotation(&vid)).unwrap();
    assert!(none.is_none());

    // もう一度止まった状態を作り、続きから行う。新しい鍵は保留中のもの。
    session::with_api(&f.home, &f.account, |api| {
        api.begin_rotation(
            &vid,
            v.version,
            2,
            &wrapped.to_string(),
            &meta.to_string(),
            &crate::testing::V1_GEN0,
        )
    })
    .unwrap();
    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    let after = f.server_state().vaults[&vid].clone();
    assert_eq!(after.key_epoch, 2);
    assert_eq!(
        crate::keys::unwrap_vault_key_unchecked(&f.master, &after).unwrap(),
        pending
    );
}

/// #16：ローテーションのあとで、サーバが古い世代のラップ済み鍵を返したら、同期を止める。
#[test]
fn rolled_back_vault_key_is_refused() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.create_item(&vid, "a");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let old = f.server_state().vaults[&vid].clone();
    items::vault_rotate_key(&ctx, &vid, false).unwrap();

    // サーバが、ローテーションの前のラップ済み鍵と世代に戻す。
    f.server.exec(
        "UPDATE vaults SET wrapped_key = ?, key_epoch = 1, \
         version = (SELECT sync_seq + 1 FROM users), sync_cursor = (SELECT sync_seq + 1 FROM users) \
         WHERE id = ?",
        &[&old.wrapped_key, &vid],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("鍵の巻き戻し"), "{err:#}");
}

/// 保留中のローテーションを、別の実行が始めたことにする（新しい鍵をラップして始めるだけ）。
pub(crate) fn begin_pending_rotation(f: &Fixture, vid: &str) -> (serk_core::SymmetricKey, String) {
    let v = f.server_state().vaults[vid].clone();
    let pending = serk_core::generate_vault_key().unwrap();
    let wrapped = serk_core::wrap_vault_key(&f.master, vid, 2, &pending).unwrap();
    let old = crate::keys::unwrap_vault_key_unchecked(&f.master, &v).unwrap();
    let meta: serk_core::Envelope = v.encrypted_metadata.parse().unwrap();
    let meta = serk_core::decrypt_vault_metadata(&old, vid, &meta).unwrap();
    let meta = serk_core::encrypt_vault_metadata(&pending, vid, &meta).unwrap();
    let begun = session::with_api(&f.home, &f.account, |api| {
        api.begin_rotation(
            vid,
            v.version,
            2,
            &wrapped.to_string(),
            &meta.to_string(),
            &crate::testing::V1_GEN0,
        )
    })
    .unwrap();
    (pending, begun.rotation_id)
}

/// #16（Codex レビュー P2）：ローテーションの取りやめにも、エージェントの書き込みの承認を求める。
#[test]
fn aborting_a_rotation_requires_write_approval() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    begin_pending_rotation(&f, &vid);
    let fake = f.use_fake_agent();
    let ctx = f.ctx(Scripted::new(&[]));
    fake.deny(true);
    let err = items::vault_rotate_key(&ctx, &vid, true).unwrap_err();
    assert!(
        format!("{err:#}").contains("承認されませんでした"),
        "{err:#}"
    );
    let pending = session::with_api(&f.home, &f.account, |api| api.rotation(&vid)).unwrap();
    assert!(pending.is_some());
    fake.deny(false);
    items::vault_rotate_key(&ctx, &vid, true).unwrap();
    let pending = session::with_api(&f.home, &f.account, |api| api.rotation(&vid)).unwrap();
    assert!(pending.is_none());
}

/// #16（Codex レビュー P2）：アイテムを復号しなくても、Vault Key を取り出した時点で鍵の世代を
/// 確認済みとして残す（名前を見るだけの空の Vault でも、鍵の巻き戻しを断れる）。
#[test]
fn unwrapping_a_vault_key_records_its_epoch() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("empty");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let old = f.server_state().vaults[&vid].clone();
    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    // ローテーションを知らない端末と同じにする（確認済みの世代が無い）。
    f.home
        .save_known(&crate::state::KnownRevisions::default())
        .unwrap();
    items::vault_list(&ctx, false).unwrap();
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .vault_epoch(&vid)
            .unwrap()
            .revision,
        2
    );

    f.server.exec(
        "UPDATE vaults SET wrapped_key = ?, key_epoch = 1, \
         version = (SELECT sync_seq + 1 FROM users), sync_cursor = (SELECT sync_seq + 1 FROM users) \
         WHERE id = ?",
        &[&old.wrapped_key, &vid],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("鍵の巻き戻し"), "{err:#}");
}

/// #16（Codex レビュー P2）：切り替えの応答は、頼んだ Vault・次の世代・今回の新しい鍵で
/// あることを確かめてから受け入れる。
#[test]
fn committed_vault_must_match_the_requested_rotation() {
    let master = serk_core::MasterKey::from_bytes([5u8; 32]);
    let new = serk_core::generate_vault_key().unwrap();
    let other = serk_core::generate_vault_key().unwrap();
    let dto = |id: &str, epoch: i64, key: &serk_core::SymmetricKey, wrap_epoch: u64| {
        crate::api::VaultDto {
            id: id.into(),
            encrypted_metadata: String::new(),
            wrapped_key: serk_core::wrap_vault_key(&master, id, wrap_epoch, key)
                .unwrap()
                .to_string(),
            generation: 1,
            key_epoch: epoch,
            version: 9,
            sync_cursor: 9,
            account_key_id: None,
            wrapping: Default::default(),
        }
    };
    let dir = crate::testing::TempDir::new();
    let home = crate::state::Home::new(dir.path());
    let epoch = |home: &crate::state::Home| {
        home.load_known()
            .unwrap()
            .vault_epoch("v")
            .map(|k| k.revision)
    };
    for bad in [
        dto("w", 2, &new, 2),   // 別の Vault
        dto("v", 3, &new, 3),   // 違う世代
        dto("v", 2, &other, 2), // 今回の鍵ではない（正しくラップされた別の鍵）
        dto("v", 2, &new, 1),   // ラップの世代が合わない
    ] {
        let err =
            items::check_committed(&home, &bad, "v", 2, crate::testing::v1_wrap(&master), &new)
                .unwrap_err();
        assert!(err.to_string().contains("合いません"), "{err:#}");
        // 4 回目のレビュー P2：断った応答の鍵の世代は、確認済みとして残さない。
        assert_eq!(epoch(&home), None);
    }
    assert!(
        items::check_committed(
            &home,
            &dto("v", 2, &new, 2),
            "v",
            2,
            crate::testing::v1_wrap(&master),
            &new
        )
        .is_ok()
    );
    assert_eq!(epoch(&home), Some(2));
}

/// #16（4 回目のレビュー P2）：同じプロセスの中で取り出した鍵を使い回すときも、使う前に毎回、
/// 確認済みの鍵の世代（ほかのプロセスが残したもの）と照らす。エージェントの方式も同じ。
#[test]
fn reused_vault_keys_are_checked_against_epochs_raised_by_other_processes() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, payload) = f.create_item(&vid, "db");
    let cache = f.server_state();
    let vault = cache.vaults[&vid].clone();
    let env = cache.item(&vid, &iid).unwrap().encrypted_payload.clone();
    let raise = |f: &Fixture| {
        f.home
            .note_verified_all(
                &[],
                &[crate::state::VerifiedVault {
                    vault_id: vid.clone(),
                    key_epoch: 2,
                    seq: i64::MAX,
                }],
            )
            .unwrap();
    };
    let stale_msg = "古いので使いません";

    let mut keys = crate::keys::Keys::Local(
        crate::keys::LocalKeys::new(f.master.clone()).with_home(f.home.clone()),
    );
    assert_eq!(keys.decrypt_item(&vault, &iid, 1, &env).unwrap(), payload);
    // ほかのプロセスが、この Vault の新しい鍵の世代を確かめた。
    raise(&f);
    let err = keys.decrypt_item(&vault, &iid, 1, &env).unwrap_err();
    assert!(format!("{err:#}").contains(stale_msg), "{err:#}");

    // エージェントの方式。
    f.home
        .save_known(&crate::state::KnownRevisions::default())
        .unwrap();
    let fake = f.use_fake_agent();
    fake.set_item(&iid, &payload);
    let ctx = f.ctx(Scripted::new(&[]));
    let mut keys = session::open_keys(&ctx, &f.account).unwrap();
    assert_eq!(keys.decrypt_item(&vault, &iid, 1, &env).unwrap(), payload);
    raise(&f);
    let err = keys.decrypt_item(&vault, &iid, 1, &env).unwrap_err();
    assert!(format!("{err:#}").contains(stale_msg), "{err:#}");
}

/// #16（Codex レビュー P2）：同期のあとで完全削除されたアイテムは、履歴が取れない（404）ので
/// 飛ばし、残りを送り続ける。
#[test]
fn staging_skips_items_purged_after_the_sync() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (a, _) = f.create_item(&vid, "a");
    let (b, _) = f.create_item(&vid, "b");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let cache = f.server_state();
    let (new, rotation_id) = begin_pending_rotation(&f, &vid);
    // 同期のあとで、ほかの端末が a を完全削除した。
    f.server.exec("DELETE FROM items WHERE id = ?", &[&a]);
    let vault = cache.vaults[&vid].clone();
    let old = crate::keys::unwrap_vault_key_unchecked(&f.master, &vault).unwrap();
    items::stage_items(
        &ctx,
        &f.account,
        &cache,
        &vault,
        &rotation_id,
        &old,
        &new,
        &[a.clone(), b.clone()],
    )
    .unwrap();
    let pending = session::with_api(&f.home, &f.account, |api| api.rotation(&vid))
        .unwrap()
        .unwrap();
    assert!(pending.missing.is_empty(), "{:?}", pending.missing);
}

/// #16（2 回目のレビュー P2）：ローテーションのかけらは、JSON 本文のバイト数で分ける。
#[test]
fn rotation_batches_are_split_by_json_body_size() {
    let limit = 4096;
    let mut batcher = crate::api::RotationBatcher::new("rot_abc", limit).unwrap();
    let pieces: Vec<crate::api::RotationPiece> = (0..500)
        .map(|n| crate::api::RotationPiece {
            id: format!("item-{n}-{}", "x".repeat(40)),
            version: 1_000_000 + n,
            revision_number: Some(n),
            encrypted_payload: "v1:e".into(),
        })
        .collect();
    // 暗号文の合計は上限より小さくても、ID や JSON のキーの分で本文は大きくなる。
    assert!(
        pieces
            .iter()
            .map(|p| p.encrypted_payload.len())
            .sum::<usize>()
            < limit
    );
    let mut batches = Vec::new();
    for p in pieces.clone() {
        if let Some(full) = batcher.push(p).unwrap() {
            batches.push(full);
        }
    }
    batches.extend(batcher.finish());
    assert!(batches.len() > 1);
    for b in &batches {
        let body =
            serde_json::to_vec(&serde_json::json!({ "rotation_id": "rot_abc", "pieces": b }))
                .unwrap();
        assert!(body.len() <= limit, "{}", body.len());
    }
    let sent: Vec<_> = batches.into_iter().flatten().map(|p| p.id).collect();
    assert_eq!(sent, pieces.into_iter().map(|p| p.id).collect::<Vec<_>>());
}

/// #16（2 回目のレビュー P2）：エージェントに鍵を預けるとき（ラップ済み鍵を確かめたとき）にも、
/// 確認済みの鍵の世代を残す。アイテムが空の Vault でも、このあとの同期で古い鍵を断れる。
#[test]
fn depositing_keys_to_the_agent_records_the_key_epoch() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("empty");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let old = f.server_state().vaults[&vid].clone();
    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    // 別の端末（ローテーションを知らないエージェント方式の端末）と同じにする。
    f.home
        .save_known(&crate::state::KnownRevisions::default())
        .unwrap();
    let _fake = f.use_fake_agent();
    f.reload();
    let cache = f.server_state();
    let masters = f.masters();
    session::deposit_vault_keys(&ctx, &mut f.account, &masters, &cache, None).unwrap();
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .vault_epoch(&vid)
            .unwrap()
            .revision,
        2
    );

    f.server.exec(
        "UPDATE vaults SET wrapped_key = ?, key_epoch = 1, \
         version = (SELECT sync_seq + 1 FROM users), sync_cursor = (SELECT sync_seq + 1 FROM users) \
         WHERE id = ?",
        &[&old.wrapped_key, &vid],
    );
    f.server
        .exec("UPDATE users SET sync_seq = sync_seq + 1", &[]);
    let err = session::sync_now(&f.home, &f.account).unwrap_err();
    assert!(format!("{err:#}").contains("鍵の巻き戻し"), "{err:#}");
}

/// #313（#156 の監査 P2）：サービスモードで話していても、サービスが `not_enrolled` を返して
/// user モードに切り替わったあとに鍵を預けたら、`user_mode_keys` を立てる（`logout`・`purge` が
/// user モード側の鍵を片付けられるように）。
#[test]
fn depositing_after_the_service_falls_back_to_user_mode_records_user_mode_keys() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let fake = f.use_fake_agent();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    // サービスモードで話し始めた（登録されていると答えた）状態：user モードの鍵は預けていない。
    let mut account = f.home.account().unwrap();
    account.agent.as_mut().unwrap().user_mode_keys = false;
    f.home.save_account(&account).unwrap();
    // 鍵を預けるときに、サービスが「この利用者は登録されていない」と返す。
    fake.fail("svc", "store_key", Some("not_enrolled"));
    let ctx = f.ctx(Scripted::new(&[]));
    let cache = f.server_state();
    let masters = f.masters();
    let mut account = f.home.account().unwrap();
    session::deposit_vault_keys(&ctx, &mut account, &masters, &cache, None).unwrap();
    let cfg = f.home.account().unwrap().agent.unwrap();
    assert!(cfg.user_mode_keys, "user モードに預けた鍵を記録する");
    assert!(!cfg.sealed_by_service);
    assert!(
        fake.mode_log()
            .iter()
            .any(|l| l.starts_with("user store_key")),
        "{:?}",
        fake.mode_log()
    );
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #16（3 回目のレビュー P1）：切り替えのあとの同期に失敗して、キャッシュに前の鍵が残っても
/// （差分に Vault が来なければ同期の照合にも当たらない）、確認済みの世代より古い鍵は、
/// 復号にも、エージェントへの預け直しにも、預けた鍵の利用にも使わない。
#[test]
fn cached_vault_key_older_than_the_verified_epoch_is_not_used() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let before = f.home.load_cache().unwrap();
    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    let mut stale = before.clone();
    stale.synced_at = Some(crate::api::now_ms());
    f.home.save_cache(&stale).unwrap();
    let mut ctx = f.ctx(Scripted::new(&[]));
    ctx.no_sync = true;
    let opts = items::GetOptions {
        field_names: false,
        field: None,
        reveal: true,
        include_deleted: false,
        otp: false,
    };
    let stale_msg = "古いので使いません";

    let err = items::item_get_to(&mut Vec::new(), &ctx, Some(&vid), &iid, &opts).unwrap_err();
    assert!(format!("{err:#}").contains(stale_msg), "{err:#}");

    // エージェントの方式：古い鍵を預け直さない。預けてある古い鍵も使わない。
    let fake = f.use_fake_agent();
    fake.clear_log();
    let masters = f.masters();
    let err =
        session::deposit_vault_keys(&ctx, &mut f.account, &masters, &stale, None).unwrap_err();
    assert!(format!("{err:#}").contains(stale_msg), "{err:#}");
    assert!(
        !fake.log().iter().any(|l| l.starts_with("store_key")),
        "{:?}",
        fake.log()
    );
    let err = items::item_get_to(&mut Vec::new(), &ctx, Some(&vid), &iid, &opts).unwrap_err();
    assert!(format!("{err:#}").contains(stale_msg), "{err:#}");
    assert!(
        !fake.log().iter().any(|l| l.starts_with("decrypt")),
        "{:?}",
        fake.log()
    );

    // 同期で新しい鍵を取り込めば使える（`known-revisions.json` の世代は 2 のまま）。
    f.home.save_cache(&crate::state::Cache::default()).unwrap();
    let cache = f.server_state();
    assert_eq!(cache.vaults[&vid].key_epoch, 2);
    let masters = f.masters();
    session::deposit_vault_keys(&ctx, &mut f.account, &masters, &cache, None).unwrap();
}

/// #16（3 回目のレビュー P2）：鍵束の方式のログインで、Master Key を確かめるために取り出した
/// Vault Key の鍵の世代を残す（エージェントに預けない方式でも）。
#[test]
fn login_records_the_key_epoch_it_verified() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.unlock_keyring();
    items::vault_rotate_key(&f.ctx(Scripted::new(&[])), &vid, false).unwrap();
    // ローテーションを知らない端末と同じにする（確認済みの世代が無い）。
    f.home
        .save_known(&crate::state::KnownRevisions::default())
        .unwrap();
    let sk = crate::secret_key::format(&f.sk);
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(
        &ctx,
        LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: true,
            timeout: 60,
            recovery_code: false,
        },
    )
    .unwrap();
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .vault_epoch(&vid)
            .map(|k| k.revision),
        Some(2)
    );
}

/// #16（3 回目のレビュー P2）：ローテーションでは、履歴をページに分けて取る（1 ページより
/// 多い履歴も、すべて暗号化し直して切り替える）。
#[test]
fn rotation_pages_through_long_histories() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "db");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let edits = crate::api::REVISIONS_PAGE as usize + 3;
    for n in 0..edits {
        let opts = EditOptions {
            title: Some(format!("db{n}")),
            ..no_edit()
        };
        items::item_edit(&ctx, Some(&vid), &iid, &opts).unwrap();
    }
    let ask = |before: Option<i64>| {
        session::with_api(&f.home, &f.account, |api| {
            api.revisions_page(&vid, &iid, before, crate::api::REVISIONS_PAGE)
        })
        .unwrap()
    };
    let (first, more) = ask(None);
    assert_eq!(first.len(), crate::api::REVISIONS_PAGE as usize);
    assert!(more);
    let (rest, more) = ask(first.last().map(|r| r.revision_number));
    assert_eq!(rest.len(), 3);
    assert!(!more);

    items::vault_rotate_key(&ctx, &vid, false).unwrap();
    let cache = f.server_state();
    let vault = cache.vaults[&vid].clone();
    assert_eq!(vault.key_epoch, 2);
    let new = crate::keys::unwrap_vault_key_unchecked(&f.master, &vault).unwrap();
    let all = session::with_api(&f.home, &f.account, |api| api.revisions(&vid, &iid)).unwrap();
    assert_eq!(all.len(), edits);
    for r in all {
        let env: serk_core::Envelope = r.encrypted_payload.parse().unwrap();
        let n = u64::try_from(r.revision_number).unwrap();
        serk_core::decrypt_item_revision(&new, &vid, &iid, n, &env).unwrap();
    }
}

/// #16（5 回目のレビュー P2）：エージェントに預ける鍵の ID に、Vault の作成世代と鍵の世代を
/// 入れる。預けた鍵と、照合した世代で使う鍵が同じ ID になる。
#[test]
fn agent_key_ids_follow_the_vault_generation_and_key_epoch() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, payload) = f.create_item(&vid, "db");
    let fake = f.use_fake_agent();
    fake.set_item(&iid, &payload);
    let cache = f.server_state();
    let ctx = f.ctx(Scripted::new(&[]));
    let masters = f.masters();
    session::deposit_vault_keys(&ctx, &mut f.account, &masters, &cache, None).unwrap();
    let vault = cache.vaults[&vid].clone();
    let id =
        crate::keys::vault_key_id(&f.account.server_account().unwrap(), &f.account.tag, &vault);
    let next = crate::keys::vault_key_id(
        &f.account.server_account().unwrap(),
        &f.account.tag,
        &crate::state::CachedVault {
            key_epoch: vault.key_epoch + 1,
            ..vault.clone()
        },
    );
    assert_ne!(id, next);
    assert!(
        fake.key_log().contains(&format!("store_key {id}")),
        "{:?}",
        fake.key_log()
    );
    f.reload();
    let mut keys = session::open_keys(&ctx, &f.account).unwrap();
    let env = cache.item(&vid, &iid).unwrap().encrypted_payload.clone();
    assert_eq!(keys.decrypt_item(&vault, &iid, 1, &env).unwrap(), payload);
    assert!(
        fake.key_log().contains(&format!("decrypt {id}")),
        "{:?}",
        fake.key_log()
    );
}

/// #16（5 回目のレビュー P2）：アイテムを復号できただけでは、鍵の世代を確認済みにしない
/// （エージェントの方式で預けた記録の無い鍵は、ラップ済み鍵の AAD を確かめていない）。
#[test]
fn decrypting_an_item_alone_does_not_record_the_key_epoch() {
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, payload) = f.create_item(&vid, "db");
    let fake = f.use_fake_agent();
    fake.set_item(&iid, &payload);
    // 預け入れの途中で止まり、預けた記録が残っていない。
    f.account.agent.as_mut().unwrap().stored.clear();
    f.home.save_account(&f.account).unwrap();
    f.home
        .save_known(&crate::state::KnownRevisions::default())
        .unwrap();
    let ctx = f.ctx(Scripted::new(&[]));
    let opts = items::GetOptions {
        field_names: false,
        field: None,
        reveal: true,
        include_deleted: false,
        otp: false,
    };
    items::item_get_to(&mut Vec::new(), &ctx, Some(&vid), &iid, &opts).unwrap();
    let known = f.home.load_known().unwrap();
    // アイテムの版番号は残るが、鍵の世代は残らない。
    assert!(known.get(&vid, &iid).is_some());
    assert_eq!(known.vault_epoch(&vid), None);
}

/// #70：キャッシュが新しく（5 分以内に同期した）ても、`serk unlock` は同期し、ほかの端末で足した
/// Vault に気づいて、その鍵をエージェントに預ける。
#[test]
fn unlock_syncs_even_with_a_fresh_cache_and_deposits_new_vaults() {
    let mut f = Fixture::new(Mode::Keyring);
    let first = f.create_vault("dev");
    let _fake = f.use_fake_agent();
    // ほかの端末が Vault を足した（この端末のキャッシュには無い）。
    let id = "v-other-device";
    let vk = serk_core::generate_vault_key().unwrap();
    let wrapped = serk_core::wrap_vault_key(&f.master, id, 1, &vk).unwrap();
    let meta = serk_core::encrypt_vault_metadata(
        &vk,
        id,
        &serk_core::VaultMetadata {
            name: "prod".into(),
            description: String::new(),
            sensitive: false,
            extra: Default::default(),
        },
    )
    .unwrap();
    session::with_api(&f.home, &f.account, |api| {
        api.create_vault(
            id,
            &meta.to_string(),
            &wrapped.to_string(),
            &crate::testing::V1_GEN0,
        )
    })
    .unwrap();
    // 直前に同期した（キャッシュは新しい）。
    let mut cache = f.home.load_cache().unwrap();
    cache.synced_at = Some(crate::api::now_ms());
    f.home.save_cache(&cache).unwrap();
    assert!(!cache.vaults.contains_key(id));

    let p = Scripted::new(&[PASSWORD]);
    session::unlock(&f.ctx(p.clone()), 300, false).unwrap();
    assert_eq!(
        p.asked.borrow().len(),
        1,
        "新しい Vault の鍵を預けるためにパスワードを聞く"
    );
    let stored = f.home.account().unwrap().agent.unwrap().stored;
    assert!(stored.contains_key(id), "{stored:?}");
    assert!(stored.contains_key(&first));
}

/// #70：同期できない（オフライン）ときは、今までどおりキャッシュで解錠する。
#[test]
fn unlock_falls_back_to_the_cache_when_offline() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.unlock_keyring();
    // サーバに届かない（空いているポートを取って閉じ、すぐ断られるアドレスにする）。
    let port = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut account = f.home.account().unwrap();
    account.server = format!("http://127.0.0.1:{port}");
    f.home.save_account(&account).unwrap();
    f.reload();
    // ロックした状態から（鍵束の Master Key だけを消す。Secret Key は残す）。
    crate::keyring::remove_master(&f.home, &f.account.tag).unwrap();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    let mut offline = f.ctx(Scripted::new(&[]));
    offline.no_sync = true;
    let (_, store) = items::open_store(&offline).unwrap();
    let v = store.vault(Some("dev")).unwrap();
    assert_eq!(store.item(&v, &iid, false).unwrap().payload.title, "api");
}

/// #70（Codex レビュー 1 回目 P2）：ほかのプロセスの同期が終わらなければ、決まった時間で待つのを
/// やめてキャッシュで解錠する。同期だけができなくても、鍵導出のパラメータは取りに行き、候補を
/// 片付ける。
#[test]
fn unlock_does_not_wait_long_for_another_sync_and_still_checks_the_candidate() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    f.unlock_keyring();
    let params = serk_core::MasterKdfParams::generate(serk_core::KdfCost {
        memory_kib: 128,
        iterations: 1,
        parallelism: 1,
    })
    .unwrap();
    f.home
        .update_master_kdf(|a| {
            a.kdf_candidate = Some(crate::state::KdfCandidate::v1(
                0,
                crate::masterkdf::dto_of(&params),
            ));
            Ok(())
        })
        .unwrap();
    f.reload();
    // ほかのプロセスが同期している（`cache.lock` を持ったまま）。
    let held = f.home.lock_cache().unwrap();
    let started = std::time::Instant::now();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    drop(held);
    assert_eq!(f.home.account().unwrap().kdf_candidate, None);
}

/// #70（Codex レビュー 2 回目 P2）：同期の API が応答しなくても、決まった時間でキャッシュの解錠に
/// 切り替える。
#[test]
fn unlock_gives_up_a_hanging_sync_within_the_budget() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    f.unlock_keyring();
    // 同期だけが応答しないサーバ（ほかは 404）。
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let url = rt.block_on(async {
        let app = axum::Router::new().route(
            "/api/v1/sync",
            axum::routing::get(|| async {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                ""
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    });
    let mut account = f.home.account().unwrap();
    account.server = url;
    f.home.save_account(&account).unwrap();
    f.reload();
    crate::keyring::remove_master(&f.home, &f.account.tag).unwrap();

    let started = std::time::Instant::now();
    session::unlock(&f.ctx(Scripted::new(&[PASSWORD])), 300, false).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    let mut offline = f.ctx(Scripted::new(&[]));
    offline.no_sync = true;
    let (_, store) = items::open_store(&offline).unwrap();
    let v = store.vault(Some("dev")).unwrap();
    assert_eq!(store.item(&v, &iid, false).unwrap().payload.title, "api");
}

/// #70（Codex レビュー 2 回目 P1）：ローテーションの切り替えの応答で確かめた鍵の世代は、ほかの
/// プロセスが `cache.lock` を持っていても、待って必ず保存する。
#[test]
fn committed_key_epoch_is_saved_even_while_another_sync_holds_the_lock() {
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let mut v = f.home.load_cache().unwrap().vaults[&vid].clone();
    let new = serk_core::generate_vault_key().unwrap();
    v.key_epoch = 2;
    v.wrapped_key = serk_core::wrap_vault_key(&f.master, &vid, 2, &new)
        .unwrap()
        .to_string();
    // ほかのプロセスが、しばらく `cache.lock` を持っている。
    let (tx, rx) = std::sync::mpsc::channel();
    let home = f.home.clone();
    let holder = std::thread::spawn(move || {
        let _held = home.lock_cache().unwrap();
        tx.send(()).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1500));
    });
    rx.recv().unwrap();
    crate::keys::accept_committed_key(Some(&f.home), crate::testing::v1_wrap(&f.master), &v, &new)
        .unwrap();
    holder.join().unwrap();
    assert_eq!(
        f.home
            .load_known()
            .unwrap()
            .vault_epoch(&vid)
            .unwrap()
            .revision,
        2
    );
}

/// #64：初めてのログインで、ポリシーが未承認なら、鍵を預ける前にポリシーの承認を求める。
/// 承認されれば、端末鍵の保存・封印・Vault ごとの鍵の保存で承認を求めない（Windows Hello は
/// ポリシーの承認の 1 回）。承認されなければ、ログインは続け、今までどおり 1 つずつ承認する。
/// ポリシーが承認済みなら、承認を求めない。
#[test]
fn first_login_asks_to_approve_the_policy_before_depositing_keys() {
    fn login_with(policy: &str) -> (Vec<String>, Vec<String>, Option<String>) {
        let mut f = Fixture::new(Mode::Keyring);
        f.create_vault("dev");
        f.create_vault("prod");
        let fake = f.use_fake_agent();
        match policy {
            "approve" => fake.flag("untrusted", true),
            "deny" => {
                fake.flag("untrusted", true);
                fake.flag("deny-policy", true);
            }
            "locked" => {
                fake.flag("untrusted", true);
                fake.flag("lock-on-policy", true);
            }
            "old-agent" => {
                fake.flag("untrusted", true);
                fake.flag("old-policy", true);
            }
            _ => {}
        }
        fake.clear_log();
        let first = serk_core::derive_first_stage(
            PASSWORD.as_bytes(),
            &f.sk,
            &f.account.kdf_params().unwrap(),
        )
        .unwrap();
        let cfg = crate::state::AgentConfig {
            bridge: fake.script.clone(),
            ..Default::default()
        };
        let link = crate::agent::Link::new(fake.script.clone(), None, Default::default());
        let args = LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: false,
            timeout: 300,
            recovery_code: false,
        };
        let result = session::finish_login(
            &f.ctx(Scripted::new(&[])),
            &crate::api::Client::new(&f.server.url),
            f.server.url.clone(),
            EMAIL.into(),
            f.account.kdf.clone(),
            first,
            f.sk.clone(),
            Some((cfg, link)),
            &args,
        );
        if let Err(e) = result {
            return (fake.hello_log(), fake.log(), Some(format!("{e:#}")));
        }
        let stored = f.home.account().unwrap().agent.unwrap().stored;
        assert_eq!(stored.len(), 2, "承認してもしなくても、鍵は預ける");
        // 端末鍵は作り直す前に消す（同じ key_id に別の素材を預けて KeyConflict にならないように）
        let keylog = fake.key_log();
        let device = crate::keys::device_key_id(&f.account.tag);
        let forget = keylog
            .iter()
            .position(|l| *l == format!("forget_keys {device}"))
            .unwrap();
        let store = keylog
            .iter()
            .position(|l| *l == format!("store_key {device}"))
            .unwrap();
        assert!(forget < store, "{keylog:?}");
        let req = std::fs::read_to_string(fake.dir.join("policy-req")).ok();
        (fake.hello_log(), fake.log(), req)
    }

    // 承認する：Windows Hello はポリシーの承認の 1 回だけ。鍵を預ける前に求める。
    let (hello, log, req) = login_with("approve");
    assert_eq!(hello, ["approve_policy"], "{log:?}");
    // 承認の要約に全件が出るよう、このあと預ける Vault の ID と名前を添える。
    let req: serde_json::Value = serde_json::from_str(&req.unwrap()).unwrap();
    let mut names: Vec<&str> = req["upcoming_vaults"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["dev", "prod"], "{req}");
    let approve = log
        .iter()
        .position(|l| l.starts_with("approve_policy"))
        .unwrap();
    let first_store = log.iter().position(|l| l.starts_with("store_key")).unwrap();
    assert!(approve < first_store, "{log:?}");

    // 承認しない：今までどおり、端末鍵の保存・Secret Key の封印・Vault ごとの鍵の保存・名前の一覧の
    // 封印で 1 回ずつ（2 つの Vault で 5 回）。
    let (hello, log, _) = login_with("deny");
    assert_eq!(hello.len(), 1 + 5, "{hello:?} {log:?}");
    assert_eq!(hello[0], "approve_policy");

    // 承認済み：求めない。
    let (hello, log, _) = login_with("trusted");
    assert!(hello.is_empty(), "{hello:?}");
    assert!(
        !log.iter().any(|l| l.starts_with("approve_policy")),
        "{log:?}"
    );

    // 要約にこのあと預ける Vault を出せない古いエージェント：一覧の無い画面で承認させず、今までどおり
    // 1 つずつ承認する（Codex レビュー 2 回目 P1）。
    let (hello, log, _) = login_with("old-agent");
    assert_eq!(hello.len(), 5, "{hello:?}");
    assert!(
        !log.iter().any(|l| l.starts_with("approve_policy")),
        "{log:?}"
    );

    // 承認を待つあいだにエージェントの解錠が切れた：鍵を預けずに止め、解錠し直すよう案内する。
    let (_, log, err) = login_with("locked");
    let err = err.expect("止める");
    assert!(err.contains("serk unlock"), "{err}");
    assert!(!log.iter().any(|l| l.starts_with("store_key")), "{log:?}");
}

/// #64（Codex レビュー 2 回目 P3）：承認の要求に添える Vault の名前は、文字の境で切り詰める
/// （長い名前 1 つで、エージェントが要求ごと断らないように）。
#[test]
fn upcoming_vault_names_are_truncated_on_char_boundaries() {
    let long = "本".repeat(500);
    let t = session::truncate_name(&long);
    assert_eq!(t.chars().count(), 64);
    assert!(t.len() <= 1024);
    assert_eq!(session::truncate_name("dev").as_str(), "dev");
}

/// #45 の移行のテストの準備：Vault を 2 つ作り、user モードに鍵を預けた（`user_mode_keys: true`）アカウントで、
/// サービスが登録された端末にする。
fn migrate_fixture() -> (Fixture, crate::testing::FakeAgent) {
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    f.create_vault("prod");
    let fake = f.use_fake_agent();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    (f, fake)
}

fn agent_json(f: &Fixture) -> serde_json::Value {
    serde_json::to_value(f.home.account().unwrap().agent).unwrap()
}

fn count(log: &[String], line: &str) -> usize {
    log.iter().filter(|l| l.starts_with(line)).count()
}

fn first(log: &[String], line: &str) -> usize {
    log.iter()
        .position(|l| l.starts_with(line))
        .unwrap_or_else(|| panic!("{line} がありません: {log:?}"))
}

/// #45：`serk agent migrate` は、サービスにポリシーと鍵を送り、サービスが持っていることを確かめてから、
/// user モードのエージェントの鍵を消し、`user_mode_keys` を `false` にする。Secret Key は user モードの
/// エージェントの端末鍵で戻し（今までの `decrypt`）、鍵はサービスにだけ預ける。
#[test]
fn migrate_moves_keys_and_policy_to_the_service_then_forgets_user_mode() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let path = f.dir.path().join("policy.json");
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();

    session::agent_migrate_from(&ctx, session::PolicySource::Given(path)).unwrap();

    let log = fake.mode_log();
    assert_eq!(log[0], "svc ping", "{log:?}");
    // サービスに送る前に、user モードで Secret Key を戻す
    assert!(
        first(&log, "user decrypt") < first(&log, "svc set_policy"),
        "{log:?}"
    );
    // 端末鍵は解錠中にしか消せないので、解錠したまま鍵を消し、そのあとロックに戻す（#366）
    assert!(
        first(&log, "user unlock") < first(&log, "user decrypt"),
        "{log:?}"
    );
    assert!(
        first(&log, "user forget_keys") < first(&log, "user lock"),
        "{log:?}"
    );
    assert!(
        first(&log, "svc set_policy") < first(&log, "svc unlock"),
        "{log:?}"
    );
    assert!(
        first(&log, "svc unlock") < first(&log, "svc store_key"),
        "{log:?}"
    );
    // 端末鍵と Vault 2 つ
    assert_eq!(count(&log, "svc store_key"), 3, "{log:?}");
    assert_eq!(count(&log, "user store_key"), 0, "{log:?}");
    // 確かめてから消す
    assert!(
        first(&log, "svc decrypt") < first(&log, "user forget_keys"),
        "{log:?}"
    );
    assert!(
        first(&log, "svc status") < first(&log, "user forget_keys"),
        "{log:?}"
    );
    assert_eq!(count(&log, "user unlock"), 1, "{log:?}");
    let account = f.home.account().unwrap();
    let cfg = account.agent.unwrap();
    assert!(!cfg.user_mode_keys);
    assert_eq!(cfg.stored.len(), 2);
    // 消す前に、サービスで封印した控えを account.json に書いている
    let at_forget = std::fs::read_to_string(fake.dir.join("account-at-forget.json")).unwrap();
    assert!(at_forget.contains("sealed_vault_names"), "{at_forget}");

    // もう一度実行しても、何も送らない
    fake.clear_log();
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap();
    assert!(fake.mode_log().is_empty());
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：サービスが登録されていない・この利用者が登録されていないときは、user モードに切り替えずに止め、
/// 鍵もポリシーも送らない。
#[test]
fn migrate_stops_without_sending_unless_the_service_takes_this_user() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let before = agent_json(&f);

    crate::agent::test_mode::set(crate::agent::AgentMode::User);
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(format!("{e:#}").contains("登録されていない"), "{e:#}");
    assert!(fake.mode_log().is_empty());

    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    fake.flag("not-enrolled", true);
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(format!("{e:#}").contains("enroll"), "{e:#}");
    assert_eq!(fake.mode_log(), vec!["svc ping"]);
    assert_eq!(agent_json(&f), before);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：ポリシーが承認されない・鍵を預けられない・預けた鍵を確かめられないときは、user モードの鍵を消さず、
/// `account.json` も変えない。サービスが途中で `not_enrolled` を返しても、user モードに鍵を送らない。
#[test]
fn migrate_keeps_user_mode_when_the_service_side_fails() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    let path = f.dir.path().join("policy.json");
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();
    let before = agent_json(&f);
    let reset = || {
        let _ = std::fs::remove_file(fake.dir.join("modelog"));
    };

    // ポリシーが承認されない：鍵を送らない
    fake.fail("svc", "set_policy", Some("denied"));
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let e =
        session::agent_migrate_from(&ctx, session::PolicySource::Given(path.clone())).unwrap_err();
    assert!(format!("{e:#}").contains("--no-policy"), "{e:#}");
    let log = fake.mode_log();
    assert_eq!(
        count(&log, "svc unlock") + count(&log, "svc store_key"),
        0,
        "{log:?}"
    );
    assert_eq!(count(&log, "user forget_keys"), 0, "{log:?}");
    fake.fail("svc", "set_policy", None);

    // 鍵を預けられない（途中で登録が外れた）：user モードに切り替えて送らない
    for code in ["denied", "not_enrolled"] {
        reset();
        fake.fail("svc", "store_key", Some(code));
        let ctx = f.ctx(Scripted::new(&[PASSWORD]));
        let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
        assert!(format!("{e:#}").contains("削除していません"), "{e:#}");
        let log = fake.mode_log();
        assert_eq!(count(&log, "user store_key"), 0, "{code}: {log:?}");
        assert_eq!(count(&log, "user forget_keys"), 0, "{code}: {log:?}");
        assert_eq!(agent_json(&f), before, "{code}");
    }
    fake.fail("svc", "store_key", None);

    // 預けたあと、サービスで Secret Key を戻せない：消さない
    reset();
    fake.fail("svc", "decrypt", Some("not_found"));
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(format!("{e:#}").contains("確認できませんでした"), "{e:#}");
    let log = fake.mode_log();
    assert_eq!(count(&log, "svc store_key"), 3, "{log:?}");
    assert_eq!(count(&log, "user forget_keys"), 0, "{log:?}");
    assert_eq!(agent_json(&f), before);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：user モードのエージェントが動いていなければ Secret Key を聞き、鍵はサービスに移す。user モードの
/// 鍵を消せなかったら `user_mode_keys` を `true` のまま残して案内し、`serk agent forget --user-mode` で
/// 消せたら `false` にする。
#[test]
fn migrate_asks_the_secret_key_and_leaves_forget_user_mode_for_later() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    fake.flag("down-user", true);
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(
        format!("{e:#}").contains("serk agent forget --user-mode"),
        "{e:#}"
    );
    let log = fake.mode_log();
    assert_eq!(count(&log, "svc store_key"), 3, "{log:?}");
    let cfg = f.home.account().unwrap().agent.unwrap();
    assert!(cfg.user_mode_keys);
    assert_eq!(cfg.stored.len(), 2);

    // user モードのエージェントが動いたら、--user-mode で消す（サービスには送らない）
    fake.flag("down-user", false);
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    let ctx = f.ctx(Scripted::new(&[]));
    session::agent_forget(&ctx, None, true).unwrap();
    let tag = f.home.account().unwrap().tag;
    // ロック中なので、残った鍵が無いことをもう一度確かめる
    assert_eq!(fake.mode_log(), vec!["user forget_keys"; 2]);
    assert_eq!(fake.log().last().unwrap(), &format!("forget_keys {tag}:"));
    assert!(!f.home.account().unwrap().agent.unwrap().user_mode_keys);

    // --user-mode を付けなければ、サービスに送る
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    session::agent_forget(&ctx, Some(&tag), false).unwrap();
    assert_eq!(fake.mode_log(), vec!["svc forget_keys"]);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：user モードのポリシーは、ファイルがあり、サービスにまだポリシーが無い（`policy_present: false`）ときだけ移す。
#[test]
fn migrate_moves_the_user_mode_policy_only_to_a_service_without_one() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    let path = f.dir.path().join("user-policy.json");
    let migrate = |answers: &[&str]| {
        let _ = std::fs::remove_file(fake.dir.join("modelog"));
        let mut account = f.home.account().unwrap();
        let cfg = account.agent.as_mut().unwrap();
        cfg.user_mode_keys = true;
        cfg.sealed_by_service = false;
        f.home.save_account(&account).unwrap();
        let ctx = f.ctx(Scripted::new(answers));
        session::agent_migrate_from(&ctx, session::PolicySource::UserAgent(path.clone())).unwrap();
        count(&fake.mode_log(), "svc set_policy")
    };
    // ファイルが無い
    assert_eq!(migrate(&[PASSWORD]), 0);
    // サービスにポリシーがある（enroll --policy で置いたものは版 0 のまま）・あるかを確かめられない（古いサービス）
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();
    for present in ["true", "null"] {
        std::fs::write(fake.dir.join("policy-present"), present).unwrap();
        assert_eq!(migrate(&[PASSWORD]), 0, "{present}");
    }
    // サービスにポリシーが無い：移す（本文はファイルのまま）
    fake.flag("policy-present", false);
    // サービスのデータを作り直す前の控えは、振り直した版と取り違えないように捨てる
    let mut account = f.home.account().unwrap();
    account.policy_marks = Some(crate::state::PolicyMarks {
        partial: true,
        inherited_prompt: Default::default(),
        version: 2,
        prompt: ["old".to_owned()].into(),
        no_prompt: Default::default(),
        default_prompt: false,
    });
    f.home.save_account(&account).unwrap();
    assert_eq!(migrate(&[PASSWORD]), 1);
    assert!(f.home.account().unwrap().policy_marks.is_none());
    let req = std::fs::read_to_string(fake.dir.join("set-policy-req")).unwrap();
    assert!(req.contains(r#""policy":"{\"vaults\":{}}""#), "{req}");
    // そのときの版 + 1 を付けて送る（あいだに入ったポリシーを上書きしない）
    assert!(req.contains(r#""policy_version":1"#), "{req}");
    // 形の違うファイルは、何も送らずに止める
    std::fs::write(&path, br#"{"valuts":{}}"#).unwrap();
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    let mut account = f.home.account().unwrap();
    let cfg = account.agent.as_mut().unwrap();
    cfg.user_mode_keys = true;
    cfg.sealed_by_service = false;
    f.home.save_account(&account).unwrap();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    assert!(
        session::agent_migrate_from(&ctx, session::PolicySource::UserAgent(path.clone())).is_err()
    );
    assert_eq!(fake.mode_log(), vec!["svc ping"]);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：鍵を預け終えて user モードの削除だけが失敗したあとのやり直しでは、サービスの控えを戻せることを
/// 確かめて削除から続け、鍵を預け直さない（サービスの端末鍵を作り直さない）。控えを戻せなければ預け直す。
#[test]
fn migrate_retry_resumes_from_forgetting_without_redepositing() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    fake.flag("down-user", true);
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &f.sk_text()]));
    assert!(session::agent_migrate_from(&ctx, session::PolicySource::None).is_err());
    let cfg = f.home.account().unwrap().agent.unwrap();
    assert!(cfg.sealed_by_service && cfg.user_mode_keys);

    // 控えを戻せないと、預け直す
    fake.flag("down-user", false);
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    fake.fail("svc", "decrypt", Some("crypto_failed"));
    fake.fail("user", "forget_keys", Some("denied"));
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    assert!(session::agent_migrate_from(&ctx, session::PolicySource::None).is_err());
    let log = fake.mode_log();
    assert_eq!(count(&log, "svc store_key"), 3, "{log:?}");
    assert_eq!(count(&log, "user forget_keys"), 0, "{log:?}");
    assert!(f.home.account().unwrap().agent.unwrap().user_mode_keys);
    fake.fail("svc", "decrypt", None);
    fake.fail("user", "forget_keys", None);

    // サービスの鍵が足りなければ（サービスが一部の鍵を復元できなかった）、消さずに預け直す
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    std::fs::write(fake.dir.join("stored-svc"), "one\n").unwrap();
    fake.fail("user", "forget_keys", Some("denied"));
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    assert!(session::agent_migrate_from(&ctx, session::PolicySource::None).is_err());
    let log = fake.mode_log();
    // 前の控えを開ける端末鍵は作り直さず、Vault の鍵だけを預け直す
    assert_eq!(count(&log, "svc store_key"), 2, "{log:?}");
    assert_eq!(count(&log, "svc forget_keys"), 0, "{log:?}");
    fake.fail("user", "forget_keys", None);

    // 控えを戻せれば、パスワードを聞かず、鍵を預けずに削除から続ける。ポリシーは送る
    let _ = std::fs::remove_file(fake.dir.join("modelog"));
    let ctx = f.ctx(Scripted::new(&[]));
    let path = f.dir.path().join("policy.json");
    std::fs::write(&path, br#"{"vaults":{}}"#).unwrap();
    session::agent_migrate_from(&ctx, session::PolicySource::Given(path)).unwrap();
    let log = fake.mode_log();
    assert_eq!(count(&log, "svc store_key"), 0, "{log:?}");
    assert_eq!(count(&log, "svc set_policy"), 1, "{log:?}");
    assert_eq!(count(&log, "svc decrypt"), 1, "{log:?}");
    assert_eq!(count(&log, "user forget_keys"), 2, "{log:?}");
    assert!(!f.home.account().unwrap().agent.unwrap().user_mode_keys);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：移行のあいだにほかのプロセスがログアウトしていたら、移行の結果を account.json に書き戻さない
/// （ログアウトの印を消さない）。user モードの鍵も消さない。
#[test]
fn migrate_does_not_undo_a_logout_made_meanwhile() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    // サービスへの store_key で、ほかのプロセスがログアウトした account.json に差し替える
    let mut account = f.home.account().unwrap();
    account.logged_out = true;
    let logged_out = fake.dir.join("logged-out.json");
    std::fs::write(&logged_out, serde_json::to_string(&account).unwrap()).unwrap();
    let hook = format!(
        "  [ \"$mode $cmd\" = 'svc store_key' ] && cp '{}' '{}'\n  case \"$cmd\" in\n",
        logged_out.display(),
        f.home.dir().join("account.json").display()
    );
    let script =
        std::fs::read_to_string(&fake.script)
            .unwrap()
            .replacen("  case \"$cmd\" in\n", &hook, 1);
    std::fs::write(&fake.script, script).unwrap();
    fake.wait_executable();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(format!("{e:#}").contains("ログアウト"), "{e:#}");
    assert!(f.home.account().unwrap().logged_out);
    assert_eq!(count(&fake.mode_log(), "user forget_keys"), 0);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #45：移行のあいだに別のアカウントでログインし直されていたら、そのアカウントの設定も user モードの鍵も変えない。
#[test]
fn migrate_does_not_touch_another_account_logged_in_meanwhile() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let (f, fake) = migrate_fixture();
    // サービスへの store_key で、ほかのプロセスがログアウトした account.json に差し替える
    let mut account = f.home.account().unwrap();
    account.tag = "ffff0000".into();
    let logged_out = fake.dir.join("logged-out.json");
    std::fs::write(&logged_out, serde_json::to_string(&account).unwrap()).unwrap();
    let hook = format!(
        "  [ \"$mode $cmd\" = 'svc store_key' ] && cp '{}' '{}'\n  case \"$cmd\" in\n",
        logged_out.display(),
        f.home.dir().join("account.json").display()
    );
    let script =
        std::fs::read_to_string(&fake.script)
            .unwrap()
            .replacen("  case \"$cmd\" in\n", &hook, 1);
    std::fs::write(&fake.script, script).unwrap();
    fake.wait_executable();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let e = session::agent_migrate_from(&ctx, session::PolicySource::None).unwrap_err();
    assert!(format!("{e:#}").contains("別のアカウント"), "{e:#}");
    assert_eq!(f.home.account().unwrap().tag, "ffff0000");
    assert!(f.home.account().unwrap().agent.unwrap().user_mode_keys);
    assert_eq!(count(&fake.mode_log(), "user forget_keys"), 0);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #127：`item get --otp` は、ワンタイムパスワードのフィールドの今のコードだけを出力する。
/// セットアップキーは出さない。フィールドが 2 つあれば `--field` で選ぶ。
#[test]
fn item_get_otp_prints_only_the_current_code() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let seed = "JBSWY3DPEHPK3PXP";
    let uri = "otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8";
    let field = |name: &str, value: &str| serk_core::Field {
        name: name.into(),
        value: value.into(),
        field_type: serk_core::FieldType::Totp,
        protected: false,
        extra: Default::default(),
    };
    let (iid, _) = f.create_item_with_fields(&vid, "site", vec![field("otp", seed)]);
    let (two, _) =
        f.create_item_with_fields(&vid, "two", vec![field("otp", seed), field("backup", uri)]);
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let get = |item: &str, field: Option<&str>| {
        let opts = items::GetOptions {
            field_names: false,
            field: field.map(str::to_owned),
            reveal: false,
            include_deleted: false,
            otp: true,
        };
        let mut out = Vec::new();
        let now =
            |t: std::time::SystemTime| t.duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let before = now(std::time::SystemTime::now());
        let r = items::item_get_to(&mut out, &ctx, Some(&vid), item, &opts);
        let after = now(std::time::SystemTime::now());
        r.map(|()| (String::from_utf8(out).unwrap(), before, after))
    };
    // 境目をまたいでも落ちないよう、呼ぶ前と後の時刻のコードのどちらかと一致すればよい。
    let expect = |value: &str, (out, before, after): (String, u64, u64)| {
        let totp = serk_core::Totp::parse(value).unwrap();
        let codes = [before, after].map(|t| format!("{}\n", totp.code_at(t).unwrap().code()));
        assert!(codes.contains(&out), "{out:?}");
        assert!(!out.contains(seed));
    };
    expect(seed, get(&iid, None).unwrap());
    expect(uri, get(&two, Some("backup")).unwrap());
    let err = get(&two, None).unwrap_err();
    assert!(format!("{err:#}").contains("--field"), "{err:#}");

    // 表示では、コードの出し方を案内する。セットアップキーは伏せたまま。
    let mut out = Vec::new();
    let opts = items::GetOptions {
        field_names: false,
        field: None,
        reveal: false,
        include_deleted: false,
        otp: false,
    };
    items::item_get_to(&mut out, &ctx, Some(&vid), &iid, &opts).unwrap();
    let shown = String::from_utf8(out).unwrap();
    assert!(shown.contains("--otp"), "{shown}");
    assert!(!shown.contains(seed), "{shown}");
}

/// #125：`vault create --sensitive` と `vault edit` で高機密の印を付け外しし、印はメタデータの暗号文の
/// 中にだけある（サーバには平文で渡さない）。名前だけを変えても印は残る。
#[test]
fn vault_marks_are_set_and_cleared_through_the_metadata() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let dev = f.create_vault("dev");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    items::vault_create(&ctx, "prod", "", true).unwrap();
    let state = f.server_state();
    let meta = |state: &crate::state::Cache, id: &str| {
        let v = &state.vaults[id];
        let key = crate::keys::unwrap_vault_key_unchecked(&f.master, v).unwrap();
        crate::keys::decrypt_vault_meta(&key, v).unwrap()
    };
    let prod = state.vaults.keys().find(|id| **id != dev).unwrap().clone();
    assert!(meta(&state, &prod).sensitive);
    assert!(!meta(&state, &dev).sensitive);
    assert!(!state.vaults[&prod].encrypted_metadata.contains("sensitive"));
    let (_, store) = items::open_store(&ctx).unwrap();
    assert_eq!(
        store.keys().vault_sensitive(&state.vaults[&prod]).unwrap(),
        Some(true)
    );
    drop(store);

    // 名前だけを変えても印は残り、印を外すと偽になる
    items::vault_edit(&ctx, "prod", Some("production"), None).unwrap();
    let state = f.server_state();
    assert_eq!(meta(&state, &prod).name, "production");
    assert!(meta(&state, &prod).sensitive);
    items::vault_edit(&ctx, "production", None, Some(false)).unwrap();
    assert!(!meta(&f.server_state(), &prod).sensitive);
    items::vault_edit(&ctx, "dev", None, Some(true)).unwrap();
    assert!(meta(&f.server_state(), &dev).sensitive);
    // 変える内容が無い・ほかの Vault と同じ名前は断る
    assert!(items::vault_edit(&ctx, "dev", None, None).is_err());
    assert!(items::vault_edit(&ctx, "dev", Some("production"), None).is_err());
}

#[test]
fn vault_edit_uses_only_the_target_agent_key_and_refreshes_sealed_names_and_marks() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    let mut f = Fixture::new(Mode::Keyring);
    let target = f.create_vault("dev");
    let other = f.create_vault("other");
    let fake = f.use_fake_agent();
    let mut account = f.home.account().unwrap();
    let config = account.agent.as_mut().unwrap();
    let other_stored = config.stored[&other].clone();
    config.sealed_vault_names = Some("sealed".into());
    // 古い控えで対象だけを編集しても、別 Vault の印を「高機密ではない」と推測しない。
    config.sealed_marks = false;
    f.home.save_account(&account).unwrap();
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&serde_json::json!({
            (&target): "dev",
            (&other): "other",
        }))
        .unwrap(),
    );

    let before = f.server_state().vaults[&target].clone();
    let vault_key = crate::keys::unwrap_vault_key_unchecked(&f.master, &before).unwrap();
    let before_meta = crate::keys::decrypt_vault_meta(&vault_key, &before).unwrap();
    fake.set_plaintext("", &serde_json::to_vec(&before_meta).unwrap());
    let mut expected = before_meta;
    "renamed".clone_into(&mut expected.name);
    expected.sensitive = true;
    let env = serk_core::encrypt_vault_metadata(&vault_key, &target, &expected).unwrap();
    std::fs::write(fake.dir.join("vault-edit-envelope"), env.to_string()).unwrap();

    let prompt = Scripted::new(&[]);
    let ctx = f.ctx(prompt.clone());
    fake.flag("old", true);
    let err = items::vault_edit(&ctx, &target, None, Some(true)).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<crate::agent::AgentError>(),
        Some(crate::agent::AgentError::Unsupported("Vault の編集"))
    ));
    assert_eq!(f.server_state().vaults[&target], before);
    fake.flag("old", false);

    fake.fail("user", "encrypt", Some("denied"));
    assert!(items::vault_edit(&ctx, "dev", Some("renamed"), Some(true)).is_err());
    assert_eq!(f.server_state().vaults[&target], before);
    fake.fail("user", "encrypt", None);

    fake.flag("deny-vault-names", true);
    // 控えを封印できなければ、サーバを更新する前に止まる。
    let err = items::vault_edit(&ctx, "dev", Some("renamed"), Some(true)).unwrap_err();
    assert!(format!("{err:#}").contains("保存できないので、変更していません"));
    assert_eq!(f.server_state().vaults[&target], before);
    fake.flag("deny-vault-names", false);

    let stopped = f.home.account().unwrap().agent.unwrap();
    items::vault_edit(&ctx, "dev", Some("renamed"), Some(true)).unwrap();
    let sent: serk_core::VaultMetadata = serde_json::from_slice(
        &STANDARD
            .decode(std::fs::read(fake.dir.join("vault-edit-plaintext")).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(sent, expected);

    let after = f.server_state().vaults[&target].clone();
    assert_eq!(after.wrapped_key, before.wrapped_key);
    assert_eq!(after.key_epoch, before.key_epoch);
    assert_eq!(
        crate::keys::decrypt_vault_meta(&vault_key, &after).unwrap(),
        expected
    );

    // サーバを更新したあと、控えを保存する前に止まった状態から、サーバでの変更を繰り返さずに復旧する。
    let mut account = f.home.account().unwrap();
    assert!(stopped.stored[&target].matches(&before));
    account.agent = Some(stopped);
    f.home.save_account(&account).unwrap();
    fake.set_plaintext("", &serde_json::to_vec(&expected).unwrap());
    items::vault_edit(&ctx, &target, Some("renamed"), Some(true)).unwrap();
    assert_eq!(f.server_state().vaults[&target].version, after.version);

    let saved = f.home.account().unwrap().agent.unwrap();
    assert!(saved.stored[&target].matches(&after));
    assert_eq!(saved.stored[&other], other_stored);
    assert!(!saved.sealed_marks);
    let (_, store) = items::open_store(&ctx).unwrap();
    assert_eq!(store.vault(Some("renamed")).unwrap().id, target);
    assert_eq!(store.keys().vault_sensitive(&after).unwrap(), Some(true));
    let other = store.vault(Some("other")).unwrap();
    assert_eq!(store.keys().vault_sensitive(&other).unwrap(), None);
    drop(store);

    assert!(prompt.asked.borrow().is_empty());
    let log = fake.log();
    assert!(
        !log.iter()
            .any(|line| line.starts_with("store_key") || line == "decrypt secret-key")
    );
    let target_key =
        crate::keys::vault_key_id(&account.server_account().unwrap(), &account.tag, &before);
    let device_key = crate::keys::device_key_id(&account.tag);
    for line in fake.key_log() {
        let (_, key) = line.split_once(' ').unwrap();
        assert!(key == target_key || key == device_key, "{line}");
    }
}

/// #125：エージェントの方式では、印を Vault の名前の一覧と同じ封印から読む。印のキーの無い一覧
/// （印を足す前の CLI が封印したもの）と、控えたあとに変わった Vault では、印は分からない。
#[test]
fn agent_keys_read_marks_from_the_sealed_names() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let prod = f.create_vault("prod");
    let dev = f.create_vault("dev");
    let fake = f.use_fake_agent();
    let mut account = f.home.account().unwrap();
    account.agent.as_mut().unwrap().sealed_vault_names = Some("sealed".into());
    f.home.save_account(&account).unwrap();
    let ctx = f.ctx(Scripted::new(&[]));
    let state = f.server_state();
    let read = |names: serde_json::Value| {
        fake.set_plaintext(
            crate::keys::SEALED_VAULT_NAMES,
            &serde_json::to_vec(&names).unwrap(),
        );
        let mut keys = session::open_keys(&ctx, &f.home.account().unwrap()).unwrap();
        (
            keys.vault_sensitive(&state.vaults[&prod]).unwrap(),
            keys.vault_sensitive(&state.vaults[&dev]).unwrap(),
        )
    };
    let mut names = std::collections::BTreeMap::from([
        (prod.clone(), "prod".to_owned()),
        (dev.clone(), "dev".to_owned()),
    ]);
    assert_eq!(read(serde_json::json!(names)), (None, None));
    crate::keys::add_marks_to_names(
        &mut names,
        &std::collections::BTreeSet::from([prod.clone()]),
    );
    assert_eq!(read(serde_json::json!(names)), (Some(true), Some(false)));
    crate::keys::add_marks_to_names(&mut names, &std::collections::BTreeSet::new());
    assert_eq!(read(serde_json::json!(names)), (Some(false), Some(false)));
}

#[test]
fn service_applies_only_selected_marks_without_a_policy_file() {
    use clap::Parser as _;

    for args in [
        &["serk", "agent", "set-policy", "--from-marks"][..],
        &[
            "serk",
            "agent",
            "set-policy",
            "--from-marks",
            "--vault",
            "prod",
        ][..],
        &["serk", "agent", "set-policy", "policy.json", "--from-marks"][..],
    ] {
        assert!(
            crate::Cli::try_parse_from(args.iter().copied()).is_ok(),
            "{args:?}"
        );
    }
    assert!(crate::Cli::try_parse_from(["serk", "agent", "set-policy"]).is_err());
    let mut f = Fixture::new(Mode::Keyring);
    let prod = f.create_vault("prod");
    let also_marked = f.create_vault("second");
    let unknown = f.create_vault("unknown");
    let fake = f.use_fake_agent();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let mut account = f.home.account().unwrap();
    let config = account.agent.as_mut().unwrap();
    config.stored.remove(&unknown);
    config.sealed_vault_names = Some("sealed".into());
    f.home.save_account(&account).unwrap();
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&serde_json::json!({
            (&prod): "prod",
            (&also_marked): "second",
            (crate::keys::SEALED_MARKS_KEY): format!("{prod},{also_marked}"),
        }))
        .unwrap(),
    );
    let prompt = Scripted::new(&[]);
    let ctx = f.ctx(prompt.clone());
    let only_prod = ["prod".to_owned()];
    let request = fake.dir.join("mark-policy-req");
    assert!(session::agent_apply_policy_marks(&ctx, &[unknown]).is_err());
    assert!(!request.exists());

    fake.flag("old", true);
    let err = session::agent_apply_policy_marks(&ctx, &only_prod).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<crate::agent::AgentError>(),
        Some(crate::agent::AgentError::Unsupported("高機密の設定の反映"))
    ));
    assert!(f.home.account().unwrap().policy_marks.is_none());
    fake.flag("old", false);

    fake.fail("svc", "set_policy_from_marks", Some("denied"));
    assert!(session::agent_apply_policy_marks(&ctx, &only_prod).is_err());
    assert!(f.home.account().unwrap().policy_marks.is_none());
    fake.fail("svc", "set_policy_from_marks", None);

    session::agent_apply_policy_marks(&ctx, &only_prod).unwrap();
    let req: serde_json::Value = serde_json::from_slice(&std::fs::read(request).unwrap()).unwrap();
    let vault = f.home.load_cache().unwrap().vaults[&prod].clone();
    assert_eq!(req["account_tag"], account.tag);
    assert!(req.get("policy").is_none());
    assert!(req.get("policy_version").is_none());
    assert_eq!(
        req["vaults"],
        serde_json::json!([{
            "vault_id":&prod, "generation":vault.generation, "key_epoch":vault.key_epoch,
        }])
    );

    let record = f.home.account().unwrap().policy_marks.unwrap();
    assert!(record.partial);
    assert_eq!(record.version, 2);
    assert_eq!(
        record.prompt,
        std::collections::BTreeSet::from([prod.clone()])
    );
    let marks = [(prod, Some(true)), (also_marked.clone(), Some(true))];
    assert_eq!(
        crate::policy_marks::drift(Some(&record), Some(2), &marks),
        [crate::policy_marks::Drift::Unverified(vec![also_marked])]
    );
    assert!(matches!(
        crate::policy_marks::drift(Some(&record), Some(3), &marks).as_slice(),
        [crate::policy_marks::Drift::PolicyChanged { .. }]
    ));
    let mut account = f.home.account().unwrap();
    account.mode = Mode::Keyring;
    f.home.save_account(&account).unwrap();
    fake.clear_log();
    let error = session::agent_apply_policy_marks(&ctx, &only_prod).unwrap_err();
    assert!(format!("{error:#}").contains("Windows サービス方式でログイン"));
    assert!(fake.log().is_empty());
    assert!(prompt.asked.borrow().is_empty());
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// 版番号はポリシーとは別のファイルにあるので、ポリシーが無くなっても残ることがある。版が控えと同じでも、
/// ポリシーが無ければ、毎回の承認を確かめられたことにしない。
#[test]
fn a_recorded_version_without_a_policy_does_not_count_as_protected() {
    let mut f = Fixture::new(Mode::Keyring);
    let vault = f.create_vault("prod");
    let (item, payload) = f.create_item(&vault, "existing");
    let envelope = f
        .server_state()
        .item(&vault, &item)
        .unwrap()
        .encrypted_payload
        .clone();
    let fake = f.use_fake_agent();
    fake.set_item(&item, &payload);
    fake.set_envelope(&envelope);
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let mut names = std::collections::BTreeMap::from([(vault.clone(), "prod".to_owned())]);
    crate::keys::add_marks_to_names(&mut names, &[vault.clone()].into());
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&names).unwrap(),
    );
    let mut account = f.home.account().unwrap();
    let config = account.agent.as_mut().unwrap();
    config.sealed_vault_names = Some("sealed".into());
    account.policy_marks = Some(crate::state::PolicyMarks {
        partial: true,
        inherited_prompt: Default::default(),
        version: 7,
        prompt: [vault.clone()].into(),
        no_prompt: Default::default(),
        default_prompt: false,
    });
    f.home.save_account(&account).unwrap();
    std::fs::write(fake.dir.join("policy-version"), "7").unwrap();
    let ctx = f.ctx(Scripted::new(&[]));
    let source = f.dir.path().join("import.env");
    std::fs::write(&source, "EXAMPLE=fixture\n").unwrap();
    let import = || items::import_env(&ctx, Some(&vault), "imported", Some(&source), &[]);
    let count = || f.server.scalar("SELECT COUNT(*) FROM items");

    let error = format!("{:#}", import().unwrap_err());
    assert!(error.contains("毎回の承認を確認できません"), "{error}");
    assert_eq!(count(), 1);
    let lines = session::policy_drift_for_tests(&ctx).unwrap().join("\n");
    assert!(lines.contains("承認なしで読める状態です"), "{lines}");

    std::fs::write(fake.dir.join("policy-present"), "true").unwrap();
    import().unwrap();
    assert_eq!(count(), 2);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

#[test]
fn service_batches_marks_and_remembers_inherited_approval() {
    let mut f = Fixture::new(Mode::Keyring);
    let vaults: Vec<_> = (0..=crate::agent::MAX_POLICY_MARK_VAULTS)
        .map(|i| f.create_vault(&format!("vault-{i}")))
        .collect();
    let fake = f.use_fake_agent();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let mut account = f.home.account().unwrap();
    account.agent.as_mut().unwrap().sealed_vault_names = Some("sealed".into());
    f.home.save_account(&account).unwrap();
    // 一覧に名前が無い Vault の印は、分からないものとして扱われる。
    let mut names: std::collections::BTreeMap<_, _> = vaults
        .iter()
        .map(|id| (id.clone(), format!("name-{id}")))
        .collect();
    crate::keys::add_marks_to_names(&mut names, &vaults.iter().cloned().collect());
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&names).unwrap(),
    );
    // 各バッチの応答に含める既定の都度承認は、要求した ID だけになるようにする。
    // 既定の控えの確認は最後の 1 件で実行する。
    let ctx = f.ctx(Scripted::new(&[]));
    session::agent_apply_policy_marks(&ctx, &[]).unwrap();
    let requests = std::fs::read_to_string(fake.dir.join("mark-policy-requests")).unwrap();
    let batches = requests
        .lines()
        .map(|line| {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            v["vaults"].as_array().unwrap().len()
        })
        .collect::<Vec<_>>();
    assert_eq!(batches, [crate::agent::MAX_POLICY_MARK_VAULTS, 1]);

    let inherited = &vaults[0];
    std::fs::write(
        fake.dir.join("inherited-mark-policy-vaults"),
        serde_json::to_vec(&[inherited]).unwrap(),
    )
    .unwrap();
    session::agent_apply_policy_marks(&ctx, std::slice::from_ref(inherited)).unwrap();
    let record = f.home.account().unwrap().policy_marks.unwrap();
    assert_eq!(record.version, 4);
    assert_eq!(record.prompt.len(), vaults.len() - 1);
    assert!(record.inherited_prompt.contains(inherited));
    assert!(
        crate::policy_marks::drift(Some(&record), Some(4), &[(inherited.clone(), Some(false))])
            .is_empty()
    );
    // 後続バッチの元の版が前回の結果と異なれば、先行バッチの確認結果を引き継がない。
    std::fs::remove_file(fake.dir.join("inherited-mark-policy-vaults")).unwrap();
    std::fs::write(fake.dir.join("skip-mark-version-at"), "5").unwrap();
    let error = session::agent_apply_policy_marks(&ctx, &[]).unwrap_err();
    assert!(format!("{error:#}").contains("別の承認ポリシーが適用されました"));
    let record = f.home.account().unwrap().policy_marks.unwrap();
    assert_eq!(record.version, 7);
    assert_eq!(record.prompt.len(), 1);
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #125：`serk agent set-policy --from-marks` は、元のファイルのこのアカウントの Vault の毎回の承認だけを
/// 印から作って送り、適用した版を控える。`--dry-run` では送らない。控えとサービスの版と印を照らして、
/// ずれを知らせる。
#[test]
fn set_policy_from_marks_sends_the_marked_policy_and_records_it() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let prod = f.create_vault("prod");
    let dev = f.create_vault("dev");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    items::vault_edit(&ctx, "prod", None, Some(true)).unwrap();
    let fake = f.use_fake_agent();
    // 鍵束の方式のまま読む（印は Vault Key で復号して読む）
    let mut account = f.home.account().unwrap();
    account.mode = Mode::Keyring;
    f.home.save_account(&account).unwrap();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    let path = f.dir.path().join("policy.json");
    let base = serde_json::json!({
        "max_grant_secs": 60,
        "vaults": {
            dev.clone(): { "require_prompt_every_time": true, "display_name": "開発" },
            "other": { "require_prompt_every_time": true }
        }
    });
    std::fs::write(&path, serde_json::to_vec(&base).unwrap()).unwrap();
    let sent = || {
        fake.log()
            .iter()
            .filter(|l| l.starts_with("set_policy"))
            .count()
    };

    session::agent_set_policy_from_marks(&ctx, &path, None, true, false).unwrap();
    assert_eq!(sent(), 0);
    assert!(f.home.account().unwrap().policy_marks.is_none());

    // 印の無い dev の毎回の承認を外す変更があるので、--allow-downgrade が無ければ送らない
    let e = session::agent_set_policy_from_marks(&ctx, &path, None, false, false).unwrap_err();
    assert!(format!("{e:#}").contains("--allow-downgrade"), "{e:#}");
    assert_eq!(sent(), 0);
    session::agent_set_policy_from_marks(&ctx, &path, None, false, true).unwrap();
    assert_eq!(sent(), 1);
    let req: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fake.dir.join("set-policy-req")).unwrap())
            .unwrap();
    let body: serde_json::Value = serde_json::from_str(req["policy"].as_str().unwrap()).unwrap();
    assert_eq!(body["max_grant_secs"], 60);
    assert_eq!(body["vaults"][&prod]["require_prompt_every_time"], true);
    assert_eq!(body["vaults"][&dev]["require_prompt_every_time"], false);
    assert_eq!(body["vaults"][&dev]["display_name"], "開発");
    assert_eq!(body["vaults"]["other"]["require_prompt_every_time"], true);
    // 元のファイルは書き換えない
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&std::fs::read(&path).unwrap()).unwrap(),
        base
    );
    let record = f.home.account().unwrap().policy_marks.unwrap();
    assert_eq!(record.version, 2);
    assert_eq!(
        record.prompt,
        std::collections::BTreeSet::from([prod.clone()])
    );

    // 控えとそろっていれば、ずれは無い。印を変える・ポリシーが変わると知らせる
    let (_, vaults) = session::account_marks_for_tests(&ctx).unwrap();
    assert!(session::policy_drift_lines_for_tests(Some(&record), 2, &vaults).is_empty());
    let changed = session::policy_drift_lines_for_tests(Some(&record), 3, &vaults);
    assert!(changed[0].contains("ポリシーが変わりました"), "{changed:?}");
    items::vault_edit(&ctx, "dev", None, Some(true)).unwrap();
    let (_, vaults) = session::account_marks_for_tests(&ctx).unwrap();
    let weak = session::policy_drift_lines_for_tests(Some(&record), 2, &vaults);
    assert_eq!(weak.len(), 1, "{weak:?}");
    assert!(
        weak[0].contains("毎回の承認になっていません") && weak[0].contains("dev"),
        "{weak:?}"
    );
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #307：`serk agent extension-vaults` は、--add の Vault の ID・作成世代・鍵の世代・メタデータの
/// 暗号文と、--remove の Vault の ID をサービスに送り、適用した版を出す。--remove はキャッシュに
/// 無ければ指定された文字列を ID として送る（削除済みの Vault を外せる）。空の指定とエラーは止める。
#[test]
fn extension_vaults_sends_vault_metadata_and_removes_ids() {
    let mut f = Fixture::new(Mode::Keyring);
    let prod = f.create_vault("prod");
    let dev = f.create_vault("dev");
    let fake = f.use_fake_agent();
    crate::agent::test_mode::set(crate::agent::AgentMode::Service {
        bridge: fake.script.clone(),
    });
    // 名前でも引けるように、封印した Vault の名前の一覧を用意する。
    let mut account = f.home.account().unwrap();
    account.agent.as_mut().unwrap().sealed_vault_names = Some("sealed".into());
    f.home.save_account(&account).unwrap();
    fake.set_plaintext(
        crate::keys::SEALED_VAULT_NAMES,
        &serde_json::to_vec(&serde_json::json!({
            (&prod): "prod",
            (&dev): "dev",
        }))
        .unwrap(),
    );
    let ctx = f.ctx(Scripted::new(&[]));
    let request = fake.dir.join("extension-vaults-req");
    let sent = || {
        fake.log()
            .iter()
            .filter(|l| l.starts_with("set_extension_vaults"))
            .count()
    };

    // --add も --remove も無ければ、何も送らずに止める。
    let err = session::agent_set_extension_vaults(&ctx, &[], &[], false).unwrap_err();
    assert!(format!("{err:#}").contains("--add"), "{err:#}");
    assert_eq!(sent(), 0);

    // キャッシュに無い Vault を --add に指定したら止める。
    assert!(session::agent_set_extension_vaults(&ctx, &["nope".to_owned()], &[], false).is_err());
    assert_eq!(sent(), 0);

    // サービスが断ったらエラー。
    fake.fail("svc", "set_extension_vaults", Some("denied"));
    assert!(session::agent_set_extension_vaults(&ctx, &["prod".to_owned()], &[], false).is_err());
    fake.fail("svc", "set_extension_vaults", None);

    // 古いエージェントは知らないコマンドとして断る。
    fake.flag("old", true);
    let err =
        session::agent_set_extension_vaults(&ctx, &["prod".to_owned()], &[], false).unwrap_err();
    assert!(matches!(
        err.downcast_ref::<crate::agent::AgentError>(),
        Some(crate::agent::AgentError::Unsupported(
            "拡張機能で使う Vault の変更"
        ))
    ));
    fake.flag("old", false);

    // 名前で --add、名前で --remove、キャッシュに無い ID の --remove。
    session::agent_set_extension_vaults(
        &ctx,
        &["prod".to_owned()],
        &["dev".to_owned(), "gone-vault".to_owned()],
        true,
    )
    .unwrap();
    let req: serde_json::Value = serde_json::from_slice(&std::fs::read(&request).unwrap()).unwrap();
    let cache = f.home.load_cache().unwrap();
    let v = &cache.vaults[&prod];
    assert_eq!(req["cmd"], "set_extension_vaults");
    assert_eq!(
        req["add"],
        serde_json::json!([{
            "vault_id": &prod,
            "generation": v.generation,
            "key_epoch": v.key_epoch,
            "metadata_ciphertext": v.encrypted_metadata,
        }])
    );
    assert_eq!(req["remove"], serde_json::json!([&dev, "gone-vault"]));
    crate::agent::test_mode::set(crate::agent::AgentMode::User);
}

/// #125（レビュー 2 回目 P2）：印を足す前の CLI が封印した名前の一覧（`sealed_marks` が偽）なら、Vault が
/// 変わっていなくても `serk unlock` で預け直し、印を封印に入れる。入れたあとは聞かない。
#[test]
fn unlock_reseals_names_without_marks_once() {
    let mut f = Fixture::new(Mode::Keyring);
    f.create_vault("dev");
    let _fake = f.use_fake_agent();
    let mut account = f.home.account().unwrap();
    account.agent.as_mut().unwrap().sealed_marks = false;
    f.home.save_account(&account).unwrap();

    let p = Scripted::new(&[PASSWORD]);
    session::unlock(&f.ctx(p.clone()), 300, false).unwrap();
    assert_eq!(
        p.asked.borrow().len(),
        1,
        "印を控えるためにパスワードを聞く"
    );
    assert!(f.home.account().unwrap().agent.unwrap().sealed_marks);

    let p = Scripted::new(&[]);
    session::unlock(&f.ctx(p.clone()), 300, false).unwrap();
    assert!(p.asked.borrow().is_empty());
}

/// #313（#156 の監査 P2）：`serk import env` は、値が `op://`・`serk://` の参照の行を、参照の
/// 文字列のまま秘密として取り込まずに止まる（値を出さない）。`--skip-line` で除けば取り込める。
#[test]
fn import_env_refuses_reference_lines() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let dir = crate::testing::TempDir::new();
    let env = dir.path().join(".env");
    let count = || f.server_state().items.get(&vid).map_or(0, |m| m.len());
    for reference in ["op://dev/app/token", "serk://dev/app/token"] {
        std::fs::write(&env, format!("KEEP=kept\nREF={reference}\n")).unwrap();
        let err = items::import_env(&ctx, Some("dev"), "refs", Some(&env), &[]).unwrap_err();
        let shown = format!("{err:#}");
        assert!(shown.contains("2 行目"), "{shown}");
        assert!(shown.contains("参照文字列"), "{shown}");
        assert!(
            shown.contains("serk run --env-file") && shown.contains("--skip-line 2"),
            "{shown}"
        );
        // 参照の値は、エラーに出さない。
        assert!(!shown.contains("token"), "{shown}");
        assert_eq!(count(), 0);
    }
    // 除いた行のほかの変数は取り込める。
    std::fs::write(&env, "KEEP=kept\nREF=op://dev/app/token\n").unwrap();
    let skip = [std::num::NonZeroUsize::new(2).unwrap()];
    items::import_env(&ctx, Some("dev"), "refs", Some(&env), &skip).unwrap();
    assert_eq!(count(), 1);
    let (_, store) = items::open_store(&ctx).unwrap();
    let found = store
        .item(&store.vault(Some("dev")).unwrap(), "refs", false)
        .unwrap();
    let names: Vec<&str> = found.payload.sections[0]
        .fields
        .iter()
        .map(|f| f.name.as_str())
        .collect();
    assert_eq!(names, ["KEEP"]);
}

/// #150：`.env` の形のファイルから作ったアイテムは、`serk read` と `serk run` で同じ値を返す。
/// 読めない行のあるファイルや、使われているタイトルでは、アイテムを作らない。
#[test]
fn import_env_creates_one_item_readable_by_read_and_run() {
    use crate::resolver::SecretResolver as _;
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let dir = crate::testing::TempDir::new();
    let env = dir.path().join(".env");
    std::fs::write(
        &env,
        "# app\nexport API_TOKEN='tok # en'\nDATABASE_URL=\"postgres://u@h/db\"\nEMPTY=\n",
    )
    .unwrap();

    let count = || f.server_state().items.get(&vid).map_or(0, |m| m.len());
    items::import_env(&ctx, Some("dev"), "app", Some(&env), &[]).unwrap();
    assert_eq!(count(), 1);

    let (_, store) = items::open_store(&ctx).unwrap();
    let read = |field: &str| {
        store
            .resolve(&format!("serk://dev/app/{field}").parse().unwrap())
            .unwrap()
            .map(|v| v.as_str().to_owned())
    };
    assert_eq!(read("API_TOKEN").as_deref(), Some("tok # en"));
    assert_eq!(read("DATABASE_URL").as_deref(), Some("postgres://u@h/db"));
    assert_eq!(read("EMPTY").as_deref(), Some(""));
    let found = store
        .item(&store.vault(Some("dev")).unwrap(), "app", false)
        .unwrap();
    assert!(found.payload.tags.is_empty());
    assert!(
        found
            .payload
            .sections
            .iter()
            .flat_map(|s| &s.fields)
            .all(|f| f.field_type == serk_core::FieldType::Hidden)
    );

    #[cfg(unix)]
    {
        let refs = dir.path().join("refs.env");
        std::fs::write(
            &refs,
            "API_TOKEN=serk://dev/app/API_TOKEN\nDATABASE_URL=serk://dev/app/DATABASE_URL\n",
        )
        .unwrap();
        let check = |script: &str| {
            let argv = ["sh", "-c", script].map(str::to_owned);
            crate::exec::run(&ctx, Some(&refs), &argv).unwrap()
        };
        let same = r#"[ "$API_TOKEN" = 'tok # en' ] && [ "$DATABASE_URL" = 'postgres://u@h/db' ]"#;
        assert_eq!(check(same), std::process::ExitCode::SUCCESS);
        assert_ne!(
            check(r#"[ "$API_TOKEN" = 'other' ]"#),
            std::process::ExitCode::SUCCESS
        );
    }

    // 読めない行があれば、行の番号と理由だけを出し、何も作らない。
    std::fs::write(&env, "A=1\nB=\"SECRETVALUE\n").unwrap();
    let err = items::import_env(&ctx, Some("dev"), "app2", Some(&env), &[]).unwrap_err();
    let shown = format!("{err:#}");
    assert!(shown.contains("2 行目"), "{shown}");
    assert!(!shown.contains("SECRETVALUE"), "{shown}");
    assert_eq!(count(), 1);

    // 暗号文がサーバの上限を超えるなら、送らずに止める（入力は 1 MiB の上限の内側）。
    std::fs::write(&env, format!("BIG={}\n", "\\".repeat(700 * 1024))).unwrap();
    let err = items::import_env(&ctx, Some("dev"), "big", Some(&env), &[]).unwrap_err();
    assert!(err.to_string().contains("大きすぎます"), "{err:#}");
    assert_eq!(count(), 1);

    // 同じタイトルのアイテムがあれば作らない。
    std::fs::write(&env, "A=1\n").unwrap();
    let err = items::import_env(&ctx, Some("dev"), "app", Some(&env), &[]).unwrap_err();
    assert!(err.to_string().contains("同じタイトル"), "{err:#}");
    assert_eq!(count(), 1);

    std::fs::write(&env, "KEEP=retained\nBAD=ambiguous#private\n").unwrap();
    let skip = [std::num::NonZeroUsize::new(2).unwrap()];
    items::import_env(&ctx, Some("dev"), "app2", Some(&env), &skip).unwrap();
    assert_eq!(count(), 2);
    let (_, store) = items::open_store(&ctx).unwrap();
    let found = store
        .item(&store.vault(Some("dev")).unwrap(), "app2", false)
        .unwrap();
    assert_eq!(found.payload.sections[0].fields.len(), 1);
    assert_eq!(found.payload.sections[0].fields[0].name, "KEEP");
}

/// #151：Bitwarden の書き出しから取り込み、同じファイルを 2 回流しても重複を作らない。
/// Vault に同じタイトルのアイテムがあれば作らない。取り込んだワンタイムパスワードでコードが出る。
#[test]
fn bitwarden_import_creates_items_once() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    let (existing, _) = f.create_item(&vid, "Note");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let path = f.dir.path().join("bitwarden.json");
    std::fs::write(&path, crate::import::SAMPLE).unwrap();

    let titles = || {
        let state = f.server_state();
        let mut keys = crate::keys::Keys::Local(crate::keys::LocalKeys::new(f.master.clone()));
        let mut out: Vec<(String, serk_core::ItemPayload)> = state
            .items_in(&vid, false)
            .map(|i| {
                let p = keys
                    .decrypt_item(
                        &state.vaults[&vid],
                        &i.id,
                        u64::try_from(i.revision).unwrap(),
                        &i.encrypted_payload,
                    )
                    .unwrap();
                (i.id.clone(), p)
            })
            .collect();
        out.sort_by(|a, b| a.1.title.cmp(&b.1.title));
        out
    };

    crate::import::bitwarden(&ctx, &path, Some("dev"), crate::import::DefaultMatch::Other).unwrap();
    let first = titles();
    let names: Vec<&str> = first.iter().map(|(_, p)| p.title.as_str()).collect();
    assert_eq!(
        names,
        [
            "Example-Site",
            "Example-Site-2",
            "My-Card",
            "Note",
            "Strict",
            "deploy-key"
        ]
    );
    // 元からあった Note は書き換えない。
    assert!(
        first
            .iter()
            .any(|(id, p)| id == &existing && p.title == "Note")
    );
    let site = &first[0].1;
    assert_eq!(site.kind, "login");
    assert_eq!(site.tags, ["Work"]);
    assert_eq!(site.field("", "password").unwrap().value, "dummy-pass-1");
    let code = items::otp_code(site, None, 59).unwrap();
    assert_eq!(code.code().len(), 6);
    // カードも取り込み、番号とセキュリティコードは hidden で保存する。
    let card = &first.iter().find(|(_, p)| p.title == "My-Card").unwrap().1;
    assert_eq!(card.kind, "card");
    assert_eq!(
        card.field("", "number").unwrap().field_type,
        serk_core::FieldType::Hidden
    );
    assert_eq!(
        card.field("", "security_code").unwrap().field_type,
        serk_core::FieldType::Hidden
    );

    // 2 回目は何も作らない。
    crate::import::bitwarden(&ctx, &path, Some("dev"), crate::import::DefaultMatch::Other).unwrap();
    let second = titles();
    assert_eq!(
        first.iter().map(|(id, _)| id).collect::<Vec<_>>(),
        second.iter().map(|(id, _)| id).collect::<Vec<_>>()
    );

    // サーバの上限を超えるアイテムは飛ばし、後ろのアイテムは取り込む。
    let big = "x".repeat(2 * 1024 * 1024);
    let long_folder = "長".repeat(crate::import::MAX_TAG_LENGTH + 1);
    let json = format!(
        r#"{{"encrypted": false, "folders": [{{"id": "f2", "name": "{long_folder}"}}], "items": [
          {{"type": 2, "name": "huge", "notes": "{big}"}},
          {{"type": 2, "name": "after-huge", "folderId": "f2", "notes": "small"}}]}}"#
    );
    let plan = crate::import::plan(json.as_bytes(), crate::import::DefaultMatch::Other).unwrap();
    let outcome = crate::import::run(&ctx, plan, Some("dev"), None).unwrap();
    assert!(outcome.warnings.iter().any(|note| {
        note.name.as_str() == "after-huge"
            && note.reason == "80 文字を超えるタグ 1 件を取り込みませんでした"
    }));
    let imported = titles();
    let after = imported
        .iter()
        .find(|(_, p)| p.title == "after-huge")
        .unwrap();
    assert!(after.1.tags.is_empty());
    assert!(!imported.iter().any(|(_, p)| p.title == "huge"));

    // 暗号化された書き出しは、サーバに触れる前に断る。
    std::fs::write(&path, r#"{"encrypted": true, "data": "2.x"}"#).unwrap();
    let err =
        crate::import::bitwarden(&ctx, &path, Some("dev"), crate::import::DefaultMatch::Other)
            .unwrap_err();
    assert!(
        format!("{err:#}").contains("暗号化された書き出し"),
        "{err:#}"
    );
}

/// 対応表の置き場所が serk の状態のフォルダなら、取り込みを始める前に断る（#376。対応表のフォルダは取り込みの
/// あいだロックするので、同じフォルダに状態を書くと終わらない）。書き方が違っても、同じフォルダなら断る。
#[test]
fn onepassword_import_refuses_a_ref_map_in_the_state_folder() {
    use crate::import::onepassword::{Source, VaultMap, fake, import};
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let vault = f.create_vault("dev");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let state = f.home.dir().to_owned();
    let link = f.dir.path().join("link");
    std::os::unix::fs::symlink(&state, &link).unwrap();
    let inside = state.join("maps");
    std::fs::create_dir(&inside).unwrap();
    let run = |table: &std::path::Path| {
        let op = fake::sample();
        let map = VaultMap {
            from: "Private".into(),
            to: "dev".into(),
        };
        let result = import(
            &ctx,
            &Source::Op(&op),
            &[map],
            Some(table),
            false,
            crate::import::DefaultMatch::Other,
        );
        let calls = op.calls.borrow().len();
        (result.map(|report| report.ref_count), calls)
    };
    for table in [
        state.join("refs.tsv"),
        link.join("refs.tsv"),
        inside.join("..").join("refs.tsv"),
    ] {
        let (result, calls) = run(&table);
        let error = format!("{:#}", result.unwrap_err());
        assert!(
            error.contains("対応表の出力先") && error.contains("設定のフォルダ"),
            "{error}"
        );
        assert_eq!(calls, 0, "1Password を読む前に止まる");
        assert!(!state.join("refs.tsv").exists());
    }
    assert_eq!(f.server_state().items_in(&vault, false).count(), 0);
    // 中のフォルダは、ロックが別なので使える。
    let (result, _) = run(&inside.join("refs.tsv"));
    assert!(result.unwrap().unwrap() > 0);
    assert!(f.server_state().items_in(&vault, false).count() > 0);
}

/// 取り込みの途中でアカウントのアイテム数の上限に達したら、そこで止まり、上限に達したことと
/// 空きを作ってから流し直せばよいことを伝える（#192）。
#[test]
fn bitwarden_import_stops_at_the_account_item_limit() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.restart_server_with(serk_server::config::Settings {
        account_item_limit: 2,
        ..serk_server::config::Settings::for_tests()
    });
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let path = f.dir.path().join("bitwarden.json");
    std::fs::write(&path, crate::import::SAMPLE).unwrap();
    let err =
        crate::import::bitwarden(&ctx, &path, Some("dev"), crate::import::DefaultMatch::Other)
            .unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("空きを作ってから再実行すると"), "{text}");
    assert!(text.contains("アイテム数が上限に達しました"), "{text}");
    assert_eq!(f.server_state().items_in(&vid, false).count(), 2);
}

/// 保存容量に収まらないアイテムは飛ばし、残りの小さいアイテムを取り込む（#192）。
#[test]
fn bitwarden_import_skips_items_that_do_not_fit_the_storage_limit() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let mut f = Fixture::new(Mode::Keyring);
    let vid = f.create_vault("dev");
    f.restart_server_with(serk_server::config::Settings {
        account_storage_limit_bytes: 64 * 1024,
        ..serk_server::config::Settings::for_tests()
    });
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let path = f.dir.path().join("bitwarden.json");
    let big = "x".repeat(200 * 1024);
    let json = format!(
        r#"{{"encrypted": false, "items": [
          {{"type": 2, "name": "big", "notes": "{big}"}},
          {{"type": 2, "name": "small", "notes": "small"}}]}}"#
    );
    std::fs::write(&path, json).unwrap();
    crate::import::bitwarden(&ctx, &path, Some("dev"), crate::import::DefaultMatch::Other).unwrap();
    assert_eq!(f.server_state().items_in(&vid, false).count(), 1);
}

/// #169：1Password の保管庫を選んで、それぞれ別の Vault へ取り込む。選ばなかった保管庫は取り込まない。
/// 2 回流しても重複を作らず、`op://` と `serk://` の対応表を所有者だけが読める権限で書き出す。
#[test]
fn onepassword_import_maps_vaults() {
    use crate::import::onepassword::{Source, VaultMap, fake};
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let personal = f.create_vault("personal");
    let work = f.create_vault("work");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    let mut op = fake::sample();
    let at_limit = "境".repeat(crate::import::MAX_TAG_LENGTH);
    let long_tag = "長".repeat(crate::import::MAX_TAG_LENGTH + 1);
    let login = op
        .outputs
        .get_mut("item get i-login --vault vp1 --format json")
        .unwrap()
        .as_mut()
        .unwrap();
    *login = login.replace(
        r#""tags":["web","dev/ops"]"#,
        &format!(r#""tags":["web","dev/ops","{at_limit}","{long_tag}"]"#),
    );
    let source = Source::Op(&op);
    let map = |from: &str, to: &str| VaultMap {
        from: from.to_owned(),
        to: to.to_owned(),
    };
    let decrypt = |vid: &str| {
        let state = f.server_state();
        let mut keys = crate::keys::Keys::Local(crate::keys::LocalKeys::new(f.master.clone()));
        let mut out: Vec<serk_core::ItemPayload> = state
            .items_in(vid, false)
            .map(|i| {
                keys.decrypt_item(
                    &state.vaults[vid],
                    &i.id,
                    u64::try_from(i.revision).unwrap(),
                    &i.encrypted_payload,
                )
                .unwrap()
            })
            .collect();
        out.sort_by(|a, b| a.title.cmp(&b.title));
        out
    };

    // 保管庫を選ばなければ、何も読まずに止まる。
    let err = crate::import::onepassword::import(
        &ctx,
        &source,
        &[],
        None,
        false,
        crate::import::DefaultMatch::Other,
    )
    .err()
    .unwrap();
    assert!(format!("{err:#}").contains("--map"), "{err:#}");
    // 入れる先の Vault が無ければ、書き込む前に止まる。
    let err = crate::import::onepassword::import(
        &ctx,
        &source,
        &[map("Private", "personal"), map("Work", "nothing")],
        None,
        false,
        crate::import::DefaultMatch::Other,
    )
    .err()
    .unwrap();
    assert!(format!("{err:#}").contains("nothing"), "{err:#}");
    assert!(decrypt(&personal).is_empty());

    let refs = f.dir.path().join("refs.tsv");
    let report = crate::import::onepassword::import(
        &ctx,
        &source,
        &[map("Private", "personal"), map("vw1", "work")],
        Some(&refs),
        false,
        crate::import::DefaultMatch::Other,
    )
    .unwrap();
    assert_eq!(report.groups.len(), 2);
    assert_eq!(report.groups[0].outcome.created, 2);
    // 読めなかったアイテム（Broken）は数えて、終了コードで知らせる。
    assert_eq!(report.groups[0].unread, 1);
    assert_eq!(report.groups[1].outcome.created, 4);
    let p = decrypt(&personal);
    let titles: Vec<&str> = p.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(titles, ["Example-Site", "deploy-key"]);
    assert_eq!(p[0].tags, ["web", "dev/ops", &at_limit, "Private"]);
    assert!(report.groups[0].outcome.warnings.iter().any(|note| {
        note.name.as_str() == "Example Site"
            && note.reason == "80 文字を超えるタグ 1 件を取り込みませんでした"
    }));
    assert_eq!(
        crate::store::find_field(&p[0], "password").unwrap().value,
        "dummy-pass-1"
    );
    let w = decrypt(&work);
    let titles: Vec<&str> = w.iter().map(|i| i.title.as_str()).collect();
    assert_eq!(
        titles,
        ["Example-API", "Example-Site", "Main-DB", "My-Card"]
    );
    assert_eq!(w[1].kind, "secret_bundle");

    let table = std::fs::read_to_string(&refs).unwrap();
    assert!(
        table.contains(
            "op://Private/Example Site/Recovery/password\tserk://personal/Example-Site/password-2\n"
        ),
        "{table}"
    );
    assert!(
        table.contains("op://Work/Example API/credential\tserk://work/Example-API/credential\n"),
        "{table}"
    );
    // カードの有効期限は 1 つの元の欄から 2 つの欄に分かれる。1 つの参照が 2 つを指すので、
    // 対応表からは外れる（どちらか一方に決めない）。
    assert_eq!(report.ref_ambiguous, 2);
    assert!(
        table.contains("op://Work/My Card/number\tserk://work/My-Card/number\n"),
        "{table}"
    );
    assert!(!table.contains("op://Work/My Card/expiry date"), "{table}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&refs).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // 対応表の参照で、取り込んだ値を読める。
    let line = table
        .lines()
        .find(|l| l.starts_with("op://Work/Main DB/password\t"))
        .unwrap();
    let serk_ref: crate::uri::SecretRef = line.split('\t').nth(1).unwrap().parse().unwrap();
    let (_, store) = items::open_for_write(&ctx).unwrap();
    use crate::resolver::SecretResolver as _;
    assert_eq!(
        store.resolve(&serk_ref).unwrap().unwrap().as_str(),
        "dummy-db-pass"
    );
    drop(store);

    // 2 回目は何も作らない。
    let report = crate::import::onepassword::import(
        &ctx,
        &source,
        &[map("Private", "personal"), map("Work", "work")],
        None,
        false,
        crate::import::DefaultMatch::Other,
    )
    .unwrap();
    assert_eq!(report.groups[0].outcome.created, 0);
    assert_eq!(report.groups[1].outcome.created, 0);
    assert_eq!(decrypt(&personal).len(), 2);
    assert_eq!(decrypt(&work).len(), 4);
    let json = crate::import::onepassword::report_json(&report, None).to_string();
    assert!(json.contains("同じタイトル"), "{json}");
    assert!(!json.contains("dummy"), "{json}");

    // 対応表の出力先が既にあるとき・作れないときは、書き込む前に止まる。
    let original = std::fs::read(&refs).unwrap();
    for (path, expect) in [
        (refs.clone(), "既にあります"),
        (
            f.dir.path().join("missing").join("refs.tsv"),
            "対応表を書き出せません",
        ),
    ] {
        let err = crate::import::onepassword::import(
            &ctx,
            &source,
            &[map("Private", "work")],
            Some(&path),
            false,
            crate::import::DefaultMatch::Other,
        )
        .err()
        .unwrap();
        assert!(format!("{err:#}").contains(expect), "{err:#}");
    }
    assert_eq!(std::fs::read(&refs).unwrap(), original);
    assert_eq!(decrypt(&work).len(), 4);

    // 同じ Vault を名前と ID で指しても 1 つにまとめる。取り込まなかったアイテムは対応表に載せない。
    let again = f.dir.path().join("refs-2.tsv");
    let report = crate::import::onepassword::import(
        &ctx,
        &source,
        &[map("Private", "work"), map("Work", &work)],
        Some(&again),
        false,
        crate::import::DefaultMatch::Other,
    )
    .unwrap();
    assert_eq!(report.groups.len(), 1);
    assert_eq!(report.groups[0].from, ["Private", "Work"]);
    let table = std::fs::read_to_string(&again).unwrap();
    assert!(!table.contains("op://Work/"), "{table}");
    assert!(
        table.contains("op://Private/deploy key/private key?ssh-format=openssh\tserk://work/deploy-key/private_key\n"),
        "{table}"
    );
    // 形式を指定しない SSH 鍵の参照も載せる。
    assert!(
        table.contains("op://Private/deploy key/private key\tserk://work/deploy-key/private_key\n"),
        "{table}"
    );
    assert_eq!(report.ref_ssh_plain, 1);
    assert!(report.ref_vault_ids.is_empty());

    // 対応表で .env とテンプレートを書き換え、書き換えた参照で値を読める（#214）。
    let env = f.dir.path().join(".env");
    std::fs::write(
        &env,
        "DB=op://Work/Main DB/password\nSSH=\"op://Private/deploy key/private key\"\nX=op://Work/Gone/x\nTOKEN=dummy-inline\n",
    )
    .unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let results =
        crate::import::rewrite::rewrite_files(std::slice::from_ref(&env), Some(&refs), &[], false)
            .unwrap();
    assert_eq!(results[0].counts.replaced, 2);
    assert_eq!(results[0].counts.remaining, [3]);
    let rewritten = std::fs::read_to_string(&env).unwrap();
    let db_ref: crate::uri::SecretRef = rewritten
        .lines()
        .next()
        .unwrap()
        .strip_prefix("DB=")
        .unwrap()
        .parse()
        .unwrap();
    let (_, store) = items::open_for_write(&ctx).unwrap();
    assert_eq!(
        store.resolve(&db_ref).unwrap().unwrap().as_str(),
        "dummy-db-pass"
    );
    drop(store);
    assert!(
        rewritten.contains("SSH=\"serk://personal/deploy-key/private_key\"\n"),
        "{rewritten}"
    );

    // Vault の名前が参照に使えない形（WebUI では付けられる）なら、ID を使ったことを結果に出す。
    let spaced = f.create_vault("two words");
    session::sync_command(&ctx).unwrap();
    let third = f.dir.path().join("refs-3.tsv");
    let report = crate::import::onepassword::import(
        &ctx,
        &source,
        &[map("Work", &spaced)],
        Some(&third),
        false,
        crate::import::DefaultMatch::Other,
    )
    .unwrap();
    assert_eq!(report.ref_vault_ids.len(), 1, "{:?}", report.ref_vault_ids);
    assert_eq!(report.ref_vault_ids[0].0, "two words");
    let json = crate::import::onepassword::report_json(&report, Some(&third)).to_string();
    assert!(json.contains("vault_ids"), "{json}");
    let table = std::fs::read_to_string(&third).unwrap();
    assert!(
        table.contains(&format!("\tserk://{spaced}/Main-DB/password\n")),
        "{table}"
    );
    assert!(!json.contains("dummy"), "{json}");
}

/// #394：`status` は、承認の画面と見比べるサーバの origin とアカウント ID を出す。控えていなければ省く。
#[test]
fn status_shows_the_origin_and_account_id_of_approvals() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    const ID: &str = "AQEBAQEBAQEBAQEBAQEBAQ";
    let f = Fixture::new(Mode::Keyring);
    let ctx = f.ctx(Scripted::new(&[]));
    let show = |id: Option<&str>| {
        ctx.home
            .update_account(|a| {
                a.server = "https://Serk.Example.com:443/base".into();
                a.account_id = id.map(str::to_owned);
                Ok(())
            })
            .unwrap();
        let view = session::status_view(&ctx, true).unwrap().unwrap();
        (session::status_json(Some(&view)), view.account_lines())
    };
    let (json, lines) = show(Some(ID));
    assert_eq!(json["server"], "https://Serk.Example.com:443/base");
    assert_eq!(json["origin"], "https://serk.example.com");
    assert_eq!(json["account_id"], ID);
    assert!(lines.contains(&"origin:       https://serk.example.com".to_owned()));
    assert!(lines.contains(&format!("アカウント ID: {ID}")));

    let (json, lines) = show(None);
    for key in ["origin", "account_id"] {
        assert!(json.get(key).is_none(), "{json}");
    }
    assert_eq!(lines.len(), 2, "{lines:?}");
}

/// #179：`status`・`vault list`・`item list` の `--json` は、一覧に出ている項目だけを決まった形で出し、
/// フィールドの値・メモ・鍵を出さない。
#[test]
fn list_json_has_fixed_keys_and_no_secret_values() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    assert_eq!(
        session::status_json(None),
        serde_json::json!({ "logged_in": false })
    );
    let f = Fixture::new(Mode::Keyring);
    let dev = f.create_vault("dev");
    let (a, _) = f.create_item(&dev, "a");
    let (b, _) = f.create_item(&dev, "b");
    f.unlock_keyring();
    let ctx = f.ctx(Scripted::new(&[]));
    items::vault_create(&ctx, "prod", "", true).unwrap();
    let opts = EditOptions {
        tags: Some(vec!["ci".into()]),
        ..no_edit()
    };
    items::item_edit(&ctx, Some(&dev), &a, &opts).unwrap();
    items::item_delete(&ctx, Some(&dev), &b, false).unwrap();

    let status = session::status_json(session::status_view(&ctx, true).unwrap().as_ref());
    assert_eq!(status["logged_in"], true);
    assert_eq!(status["server"], f.account.server.as_str());
    assert_eq!(status["email"], EMAIL);
    assert_eq!(status["session"], true);
    assert_eq!(status["unlock_method"], "keyring");
    assert_eq!(status["unlocked"], true);
    assert_eq!(status["policy"], serde_json::Value::Null);
    assert_eq!(status["cache"]["vaults"], 2);
    assert_eq!(status["cache"]["items"], 2);
    assert_eq!(status["undeposited_vaults"], serde_json::json!([]));

    let vaults = items::vault_list_json(&items::vault_rows(&ctx).unwrap());
    let mut list = vaults["vaults"].as_array().unwrap().clone();
    list.sort_by_key(|v| v["name"].as_str().unwrap().to_owned());
    assert_eq!(list[0]["id"], dev.as_str());
    assert_eq!(list[0]["name"], "dev");
    assert_eq!(list[0]["items"], 1);
    assert_eq!(list[0]["sensitive"], false);
    assert_eq!(list[1]["name"], "prod");
    assert_eq!(list[1]["items"], 0);
    assert_eq!(list[1]["sensitive"], true);
    for v in &list {
        let mut keys: Vec<_> = v.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(keys, ["id", "items", "name", "sensitive"]);
    }

    let live = items::item_list_json(&items::item_rows(&ctx, None, false).unwrap());
    assert_eq!(
        live,
        serde_json::json!({ "items": [{
            "id": a,
            "vault_id": dev,
            "vault": "dev",
            "title": "a",
            "kind": "secret_bundle",
            "tags": ["ci"],
            "deleted_at": null,
        }]})
    );
    let trash = items::item_list_json(&items::item_rows(&ctx, Some("dev"), true).unwrap());
    let trash = trash["items"].as_array().unwrap();
    assert_eq!(trash.len(), 1);
    assert_eq!(trash[0]["id"], b.as_str());
    assert_eq!(trash[0]["title"], "b");
    assert!(trash[0]["deleted_at"].as_i64().unwrap() > 0);

    for out in [&status, &vaults, &live] {
        let text = out.to_string();
        for secret in ["a-token", "b-token", PASSWORD, f.sk_text().as_str()] {
            assert!(!text.contains(secret), "{text}");
        }
    }
    let text = serde_json::Value::Array(trash.clone()).to_string();
    assert!(!text.contains("b-token"), "{text}");

    // ログアウトしたあとは account.json が残っていても、ログインしていない扱い。
    session::logout(&ctx).unwrap();
    let status = session::status_json(session::status_view(&ctx, true).unwrap().as_ref());
    assert_eq!(status, serde_json::json!({ "logged_in": false }));
}
