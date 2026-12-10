//! `serk account password`・`email`・`delete` と、解錠での `GET /account`（ADR 0016 の段取り 5）の
//! 通しのテスト。実際のサーバ（インメモリ DB）を同じプロセスで立てる。
//!
//! 目標（`SERK_KDF_TARGET`）を小さなコストにして起動し直す。目標が無いと、パスワードを変えたあとの
//! 第 2 段は `serk-core` の下限（64 MiB）になり、テストでの導出が重いため。

use serk_server::config::Argon2Cost;

use crate::account;
use crate::items;
use crate::session::{self, Ctx};
use crate::state::Mode;
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted};

const TARGET: Argon2Cost = Argon2Cost {
    memory_kib: 128,
    iterations: 1,
    parallelism: 1,
};

const NEW_PASSWORD: &str = "a brand new passphrase";

fn read_title(ctx: &Ctx, vault: &str, item: &str) -> anyhow::Result<String> {
    let (_, store) = items::open_store(ctx)?;
    let v = store.vault(Some(vault))?;
    Ok(store.item(&v, item, false)?.payload.title.clone())
}

/// 目標を上げたサーバで、鍵束で解錠した端末（第 2 段は v1 のまま。パスワードの変更で v2 になる）。
fn fixture() -> Option<Fixture> {
    if crate::keyring::keyring_unavailable() {
        return None;
    }
    let mut f = Fixture::new(Mode::Keyring);
    f.raise_target(TARGET);
    f.unlock_keyring();
    Some(f)
}

/// ログインしたあとに、パスキーが登録された（step-up の時刻を持つセッションは無い）。
fn add_passkey(f: &Fixture) {
    f.server.exec(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, randomblob(16), '{}', 'key', 0 FROM users",
        &[],
    );
}

#[test]
fn password_change_rewraps_and_keeps_items_readable() {
    let Some(f) = fixture() else { return };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let before_session = f.home.load_session().unwrap().unwrap().session_id;

    // 新しいパスワードの確認が違えば、何も送らない。
    let ctx = f.ctx(Scripted::new(&[PASSWORD, NEW_PASSWORD, "different"]));
    let err = account::password(&ctx).unwrap_err();
    assert!(format!("{err:#}").contains("一致しません"), "{err:#}");
    assert_eq!(f.server.scalar("SELECT auth_epoch FROM users"), 0);

    let ctx = f.ctx(Scripted::new(&[PASSWORD, NEW_PASSWORD, NEW_PASSWORD]));
    account::password(&ctx).unwrap();
    assert_eq!(f.server.scalar("SELECT auth_epoch FROM users"), 1);
    assert_eq!(
        f.server.scalar("SELECT master_key_generation FROM users"),
        1
    );

    // 新しいセッションに入れ替わり、候補は残らず、新しいキャッシュを保存したので古い世代は消えた。
    let session = f.home.load_session().unwrap().unwrap();
    assert_ne!(session.session_id, before_session);
    let acc = f.home.account().unwrap();
    assert_eq!(acc.kdf_candidate, None);
    assert_eq!(
        acc.kdf_known
            .iter()
            .map(|k| k.generation)
            .collect::<Vec<_>>(),
        vec![1]
    );
    // 鍵束の Master Key は新しいものに入れ替わっていて、そのまま読める。
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");

    // ロックして、新しいパスワードで解錠できる。古いパスワードでは開けない。
    session::lock(&ctx).unwrap();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    assert!(session::unlock(&ctx, 300, false).is_err());
    let ctx = f.ctx(Scripted::new(&[NEW_PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");
}

#[test]
fn wrong_current_password_changes_nothing() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    let ctx = f.ctx(Scripted::new(&[
        "not the password",
        NEW_PASSWORD,
        NEW_PASSWORD,
    ]));
    let err = account::password(&ctx).unwrap_err();
    assert!(format!("{err:#}").contains("違います"), "{err:#}");
    assert_eq!(f.server.scalar("SELECT auth_epoch FROM users"), 0);
    assert_eq!(f.home.account().unwrap().kdf_candidate, None);
}

#[test]
fn email_change_keeps_keys_and_updates_the_account() {
    let Some(f) = fixture() else { return };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    let tag = f.home.account().unwrap().tag;
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    account::email(&ctx, "New@Example.com").unwrap();
    let acc = f.home.account().unwrap();
    assert_eq!(acc.email, "new@example.com");
    // 鍵束とエージェントの鍵の名前は変えない。
    assert_eq!(acc.tag, tag);
    assert_eq!(read_title(&ctx, "dev", &iid).unwrap(), "api");
    assert_eq!(
        f.server
            .scalar("SELECT count(*) FROM users WHERE email = 'new@example.com'"),
        1
    );

    // 今のパスワードが違えば変えない。
    let ctx = f.ctx(Scripted::new(&["not the password"]));
    let err = account::email(&ctx, "other@example.com").unwrap_err();
    assert!(format!("{err:#}").contains("違います"), "{err:#}");
    assert_eq!(f.home.account().unwrap().email, "new@example.com");
}

#[test]
fn delete_removes_the_account_and_local_state() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");

    // メールアドレスが一致しなければ、何もしない。
    let ctx = f.ctx(Scripted::new(&["someone@example.com"]));
    assert!(account::delete(&ctx).is_err());
    assert_eq!(f.server.scalar("SELECT count(*) FROM users"), 1);

    let ctx = f.ctx(Scripted::new(&[EMAIL, PASSWORD]));
    account::delete(&ctx).unwrap();
    assert_eq!(f.server.scalar("SELECT count(*) FROM users"), 0);
    assert_eq!(f.server.scalar("SELECT count(*) FROM vaults"), 0);
    assert!(f.home.load_account().unwrap().is_none());
    assert!(f.home.load_session().unwrap().is_none());
}

#[test]
fn passkey_accounts_are_sent_to_the_webui() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    add_passkey(&f);
    let check = |e: anyhow::Error| assert!(format!("{e:#}").contains("WebUI"), "{e:#}");

    let ctx = f.ctx(Scripted::new(&[PASSWORD, NEW_PASSWORD, NEW_PASSWORD]));
    check(account::password(&ctx).unwrap_err());
    // 断られたので、候補は残さない。
    assert_eq!(f.home.account().unwrap().kdf_candidate, None);
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    check(account::email(&ctx, "new@example.com").unwrap_err());
    let ctx = f.ctx(Scripted::new(&[EMAIL, PASSWORD]));
    check(account::delete(&ctx).unwrap_err());
    assert_eq!(f.server.scalar("SELECT auth_epoch FROM users"), 0);
    assert_eq!(f.server.scalar("SELECT count(*) FROM users"), 1);
}

/// パスキーのあるアカウントでは、鍵のローテーションとアイテムの完全な削除も WebUI へ案内する（#199）。
/// ローテーションは始めるときに断られるので、確定できないローテーションを残さない。
#[test]
fn passkey_accounts_rotate_and_purge_in_the_webui() {
    let Some(f) = fixture() else { return };
    let vid = f.create_vault("dev");
    let (iid, _) = f.create_item(&vid, "api");
    add_passkey(&f);
    let check = |e: anyhow::Error| assert!(format!("{e:#}").contains("WebUI"), "{e:#}");
    let ctx = f.ctx(Scripted::new(&[]));

    check(items::vault_rotate_key(&ctx, &vid, false).unwrap_err());
    assert_eq!(f.server.scalar("SELECT count(*) FROM vault_rotations"), 0);
    check(items::item_delete(&ctx, Some(&vid), &iid, true).unwrap_err());
    assert_eq!(f.server.scalar("SELECT count(*) FROM items"), 1);
    // ゴミ箱へ移すのは、今までどおりできる。
    items::item_delete(&ctx, Some(&vid), &iid, false).unwrap();
}

/// パスキーで承認したばかりのセッションでも、再暗号化のあいだに step-up の時間が過ぎたら、
/// 確定できないローテーションを残さずに取りやめる（#199）。
#[test]
fn rotation_is_aborted_when_the_step_up_expires_midway() {
    let Some(f) = fixture() else { return };
    let vid = f.create_vault("dev");
    f.create_item(&vid, "api");
    add_passkey(&f);
    let fresh = "UPDATE sessions SET second_factor_at = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";
    f.server.exec(fresh, &[]);
    // 始めた直後に、step-up の時間が過ぎたことにする。
    f.server.exec(
        "CREATE TRIGGER expire_step_up AFTER INSERT ON vault_rotations
         BEGIN UPDATE sessions SET second_factor_at = NULL; END",
        &[],
    );
    let ctx = f.ctx(Scripted::new(&[]));
    let err = items::vault_rotate_key(&ctx, &vid, false).unwrap_err();
    assert!(format!("{err:#}").contains("WebUI"), "{err:#}");
    assert_eq!(f.server.scalar("SELECT count(*) FROM vault_rotations"), 0);

    // 取りやめは、そのローテーションの ID のときだけ消す。暗号化し直したかけらを送ったあとに、ほかの
    // 端末が始め直した（ID が変わった）ことにする。
    f.server.exec("DROP TRIGGER expire_step_up", &[]);
    f.server.exec(fresh, &[]);
    f.server.exec(
        "CREATE TRIGGER restarted_elsewhere AFTER INSERT ON vault_rotation_items
         BEGIN
           UPDATE vault_rotations SET rotation_id = 'rot_elsewhere';
           UPDATE sessions SET second_factor_at = NULL;
         END",
        &[],
    );
    assert!(items::vault_rotate_key(&ctx, &vid, false).is_err());
    assert_eq!(
        f.server
            .scalar("SELECT count(*) FROM vault_rotations WHERE rotation_id = 'rot_elsewhere'"),
        1
    );
}

#[test]
fn unlock_records_the_account_id_and_stops_when_it_changes() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    let id = f.home.account().unwrap().account_id.unwrap();
    assert_eq!(id.len(), 22);

    // ほかの端末がメールアドレスを変えた：控えたメールアドレスを書き換える。
    f.server
        .exec("UPDATE users SET email = 'moved@example.com'", &[]);
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    let acc = f.home.account().unwrap();
    assert_eq!(acc.email, "moved@example.com");
    assert_eq!(acc.account_id.as_deref(), Some(id.as_str()));

    // サーバが違うアカウントの ID を返したら、止める。
    f.server
        .exec("UPDATE users SET public_id = randomblob(16)", &[]);
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    let err = session::unlock(&ctx, 300, false).unwrap_err();
    assert!(format!("{err:#}").contains("違います"), "{err:#}");
    assert_eq!(
        f.home.account().unwrap().account_id.as_deref(),
        Some(id.as_str())
    );
}

#[test]
fn login_after_an_email_change_keeps_the_key_names() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    // 一度オンラインで解錠して、アカウントの ID を控える。
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    let tag = f.home.account().unwrap().tag;
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    account::email(&ctx, "renamed@example.com").unwrap();

    // 新しいメールアドレスでログインし直しても、鍵束とエージェントの鍵の名前は前のまま。
    let sk = f.sk_text();
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(
        &ctx,
        session::LoginArgs {
            server: f.server.url.clone(),
            email: Some("renamed@example.com".into()),
            device_name: None,
            no_agent: true,
            timeout: 300,
            recovery_code: false,
        },
    )
    .unwrap();
    let acc = f.home.account().unwrap();
    assert_eq!(acc.email, "renamed@example.com");
    assert_eq!(acc.tag, tag);
}

/// 知らせた文の一覧を取り出して空にする。
fn take_notices() -> Vec<String> {
    session::NOTICES.with(|n| std::mem::take(&mut *n.borrow_mut()))
}

/// 2026-01-02 03:04:05 UTC（ミリ秒）。
const RECOVERED_AT: i64 = 1_767_323_045_000;

#[test]
fn recovery_is_notified_once_per_account_on_this_device() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    take_notices();
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(take_notices(), Vec::<String>::new());
    let id = f.home.account().unwrap().account_id.unwrap();

    // ほかのアカウントの控え（より新しい時刻）は、このアカウントの知らせを止めない。
    f.home
        .update_master_kdf(|a| {
            a.recovery_notified
                .insert("another-account".into(), RECOVERED_AT + 1);
            Ok(())
        })
        .unwrap();
    // 端末の名前の制御文字は落として出す。
    f.server.exec(
        &format!(
            "UPDATE users SET recovery_used_at = {RECOVERED_AT}, recovery_used_device = 'laptop' || char(27) || '[31m'"
        ),
        &[],
    );
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(
        take_notices(),
        vec![
            "2026-01-02 03:04:05 UTC に laptop[31m から、復旧キーでマスターパスワードが再設定されました。"
                .to_owned()
        ]
    );
    let acc = f.home.account().unwrap();
    assert_eq!(acc.recovery_notified.get(&id), Some(&RECOVERED_AT));
    assert_eq!(
        acc.recovery_notified.get("another-account"),
        Some(&(RECOVERED_AT + 1))
    );

    // 同じ時刻は、解錠し直しても、ログインし直しても、もう知らせない。
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    let sk = f.sk_text();
    let ctx = f.ctx(Scripted::new(&[PASSWORD, &sk]));
    session::login(
        &ctx,
        session::LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: true,
            timeout: 300,
            recovery_code: false,
        },
    )
    .unwrap();
    assert_eq!(take_notices(), Vec::<String>::new());

    // 新しく再設定されたら、また知らせる（端末の名前が無ければ省く）。
    f.server.exec(
        &format!(
            "UPDATE users SET recovery_used_at = {}, recovery_used_device = NULL",
            RECOVERED_AT + 60_000
        ),
        &[],
    );
    let ctx = f.ctx(Scripted::new(&[PASSWORD]));
    session::unlock(&ctx, 300, false).unwrap();
    assert_eq!(
        take_notices(),
        vec![
            "2026-01-02 03:05:05 UTC に、復旧キーでマスターパスワードが再設定されました。"
                .to_owned()
        ]
    );
}

/// サーバがこの端末のセッションを、理由を付けて失効させた。
fn revoke_sessions(f: &Fixture, reason: &str) {
    f.server.exec(
        &format!("UPDATE sessions SET revoked_at = {RECOVERED_AT}, revoked_reason = '{reason}'"),
        &[],
    );
}

#[test]
fn revoked_session_explains_recovery_before_asking_the_password() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    revoke_sessions(&f, "recovery");
    take_notices();
    let ctx = f.ctx(Scripted::new(&[]));
    let err = session::sync_command(&ctx).unwrap_err();
    assert!(format!("{err:#}").contains("`serk login`"), "{err:#}");
    assert_eq!(
        take_notices(),
        vec![
            "2026-01-02 03:04:05 UTC に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。"
                .to_owned()
        ]
    );
    // セッションは消え、ログインし直しになる。
    assert!(f.home.load_session().unwrap().is_none());
}

#[test]
fn login_explains_a_revoked_session_before_asking_the_password() {
    let Some(f) = fixture() else { return };
    // アクセストークンは切れている：リフレッシュトークンの要求で失効の理由を受け取る。
    let mut s = f.home.load_session().unwrap().unwrap();
    s.access_expires_at = 0;
    f.home.save_session(&s).unwrap();
    revoke_sessions(&f, "password_changed");
    take_notices();
    // パスワードに答えない：案内は、パスワードを聞く前に出ている。
    let prompter = Scripted::new(&[]);
    let ctx = f.ctx(prompter.clone());
    session::login(
        &ctx,
        session::LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: true,
            timeout: 300,
            recovery_code: false,
        },
    )
    .unwrap_err();
    assert_eq!(prompter.asked.borrow().len(), 1);
    assert_eq!(
        take_notices(),
        vec!["2026-01-02 03:04:05 UTC に、マスターパスワードが変更されました。".to_owned()]
    );
    assert!(f.home.load_session().unwrap().is_none());
}

/// 1 回目のレビューの P2：手元でリフレッシュトークンの期限も切れていても、サーバが保持する失効の理由を出す。
#[test]
fn login_explains_a_revoked_session_whose_tokens_expired_locally() {
    let Some(f) = fixture() else { return };
    let mut s = f.home.load_session().unwrap().unwrap();
    s.access_expires_at = 0;
    s.refresh_expires_at = 0;
    f.home.save_session(&s).unwrap();
    revoke_sessions(&f, "recovery");
    take_notices();
    let prompter = Scripted::new(&[]);
    let ctx = f.ctx(prompter.clone());
    session::login(
        &ctx,
        session::LoginArgs {
            server: f.server.url.clone(),
            email: Some(EMAIL.into()),
            device_name: None,
            no_agent: true,
            timeout: 300,
            recovery_code: false,
        },
    )
    .unwrap_err();
    assert_eq!(prompter.asked.borrow().len(), 1);
    assert_eq!(
        take_notices(),
        vec![
            "2026-01-02 03:04:05 UTC に、復旧キーでマスターパスワードが再設定されました。心当たりがない場合はサーバの管理者に連絡してください。"
                .to_owned()
        ]
    );
    assert!(f.home.load_session().unwrap().is_none());
}

/// 2 回目のレビューの P2：手元でトークンの期限が切れたあとの同期でも、サーバが保持する失効の理由を出す。
#[test]
fn sync_explains_a_revoked_session_whose_tokens_expired_locally() {
    let Some(f) = fixture() else { return };
    let mut s = f.home.load_session().unwrap().unwrap();
    s.access_expires_at = 0;
    s.refresh_expires_at = 0;
    f.home.save_session(&s).unwrap();
    revoke_sessions(&f, "password_changed");
    take_notices();
    let ctx = f.ctx(Scripted::new(&[]));
    session::sync_command(&ctx).unwrap_err();
    assert_eq!(
        take_notices(),
        vec!["2026-01-02 03:04:05 UTC に、マスターパスワードが変更されました。".to_owned()]
    );
    assert!(f.home.load_session().unwrap().is_none());
}

/// 2 回目のレビューの P2：サーバが失効させたと明示したら、古いキャッシュを開かず、パスワードも聞かない。
#[test]
fn unlock_stops_when_the_server_revoked_the_session() {
    let Some(f) = fixture() else { return };
    f.create_vault("dev");
    revoke_sessions(&f, "recovery");
    take_notices();
    let prompter = Scripted::new(&[PASSWORD]);
    let ctx = f.ctx(prompter.clone());
    let err = session::unlock(&ctx, 300, false).unwrap_err();
    assert!(format!("{err:#}").contains("`serk login`"), "{err:#}");
    assert!(prompter.asked.borrow().is_empty());
    assert_eq!(take_notices().len(), 1);
}
