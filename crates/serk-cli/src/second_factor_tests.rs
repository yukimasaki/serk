//! パスキーを登録したアカウントの `serk login`（ADR 0015 の 3-2）。
//!
//! 承認の画面でのパスキーの確かめは WebUI の役目なので、ここではサーバの DB を直接書き換えて
//! 承認・拒否・期限切れを起こす。問い合わせのあいだの待ちは [`session::PAUSE`] で差し替える。

use std::cell::RefCell;
use std::rc::Rc;
use std::time::Duration;

use crate::session::{self, LoginArgs};
use crate::state::Mode;
use crate::testing::{EMAIL, Fixture, PASSWORD, Scripted, ServerDb};

/// アカウントにパスキーを登録した状態にする（ログインが 202 になる）。
fn with_passkey(f: &Fixture) {
    f.server.exec(
        "INSERT INTO webauthn_credentials (user_id, credential_id, passkey, name, created_at)
         SELECT id, x'01', '{}', 'k', 0 FROM users",
        &[],
    );
}

fn args(f: &Fixture, recovery_code: bool) -> LoginArgs {
    LoginArgs {
        server: f.server.url.clone(),
        email: Some(EMAIL.into()),
        device_name: Some("work laptop (cli)".into()),
        no_agent: true,
        timeout: 60,
        recovery_code,
    }
}

/// 問い合わせのあいだの待ちごとに `on_pause(何回目, 待った時間, DB)` を呼ぶ。待った時間を返す。
fn on_pause(
    db: ServerDb,
    mut f: impl FnMut(usize, &ServerDb) + 'static,
) -> Rc<RefCell<Vec<Duration>>> {
    let pauses = Rc::new(RefCell::new(Vec::new()));
    let recorded = pauses.clone();
    session::PAUSE.with(|p| {
        *p.borrow_mut() = Box::new(move |d| {
            recorded.borrow_mut().push(d);
            let n = recorded.borrow().len();
            f(n, &db);
        });
    });
    pauses
}

const APPROVE: &str = "UPDATE pending_logins SET status = 'approved',
     approved_at = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)";
/// 次の問い合わせを、間隔を待たずに通す。
const ALLOW_NEXT_POLL: &str = "UPDATE pending_logins SET last_poll_at = NULL";

fn login(f: &Fixture, recovery_code: bool, answers: &[&str]) -> anyhow::Result<()> {
    let ctx = f.ctx(Scripted::new(answers));
    session::login(&ctx, args(f, recovery_code))
}

#[test]
fn login_waits_for_approval_and_keeps_the_session() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    with_passkey(&f);
    let pauses = on_pause(f.server.db(), |n, db| {
        db.exec(ALLOW_NEXT_POLL);
        if n == 2 {
            db.exec(APPROVE);
        }
    });
    let sk = crate::secret_key::format(&f.sk);
    login(&f, false, &[PASSWORD, &sk]).unwrap();
    // サーバの間隔（3 秒）で 2 回待ち、2 回目のあとで承認された。
    assert_eq!(*pauses.borrow(), vec![Duration::from_secs(3); 2]);
    assert_eq!(f.server.scalar("SELECT COUNT(*) FROM pending_logins"), 0);
    // 2 つ目の要素を通ったセッションで API を呼べる。
    let account = f.home.account().unwrap();
    session::with_api(&f.home, &account, |api| api.sync(0, None)).unwrap();
    assert_eq!(
        f.server.scalar(
            "SELECT COUNT(*) FROM sessions
             WHERE device_name = 'serk-cli (work laptop (cli))' AND second_factor_at IS NOT NULL"
        ),
        1
    );
}

#[test]
fn slow_down_lengthens_the_interval() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    with_passkey(&f);
    // 2 回目の問い合わせの前に、前の問い合わせを「今」にして、間隔より早い問い合わせにする。
    let pauses = on_pause(f.server.db(), |n, db| {
        if n == 2 {
            db.exec(
                "UPDATE pending_logins
                 SET last_poll_at = CAST((julianday('now') - 2440587.5) * 86400000 AS INTEGER)",
            );
        }
        if n == 3 {
            db.exec(ALLOW_NEXT_POLL);
            db.exec(APPROVE);
        }
    });
    let sk = crate::secret_key::format(&f.sk);
    login(&f, false, &[PASSWORD, &sk]).unwrap();
    assert_eq!(
        *pauses.borrow(),
        vec![
            Duration::from_secs(3),
            Duration::from_secs(3),
            Duration::from_secs(8)
        ]
    );
}

#[test]
fn denied_login_stops_without_a_session() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    with_passkey(&f);
    let before = std::fs::read(f.home.dir().join("session.json")).ok();
    on_pause(f.server.db(), |_, db| {
        db.exec(ALLOW_NEXT_POLL);
        db.exec("DELETE FROM pending_logins");
    });
    let sk = crate::secret_key::format(&f.sk);
    let err = login(&f, false, &[PASSWORD, &sk]).unwrap_err();
    assert!(
        format!("{err:#}").contains("拒否されたか、有効期限が切れました"),
        "{err:#}"
    );
    // 前のセッションのまま（新しいセッションを保存していない）。
    assert_eq!(
        std::fs::read(f.home.dir().join("session.json")).ok(),
        before
    );
}

#[test]
fn expired_login_stops() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    with_passkey(&f);
    let pauses = on_pause(f.server.db(), |_, db| {
        db.exec(ALLOW_NEXT_POLL);
        db.exec("UPDATE pending_logins SET expires_at = 1");
    });
    let sk = crate::secret_key::format(&f.sk);
    let err = login(&f, false, &[PASSWORD, &sk]).unwrap_err();
    assert!(
        format!("{err:#}").contains("有効期限が切れました"),
        "{err:#}"
    );
    assert_eq!(pauses.borrow().len(), 1);
}

#[test]
fn recovery_code_is_asked_on_the_terminal() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    with_passkey(&f);
    let pauses = on_pause(f.server.db(), |_, _| {});
    let sk = crate::secret_key::format(&f.sk);
    let prompter = Scripted::new(&[PASSWORD, &sk, "AAAA-BBBB-CCCC-DDDD"]);
    let ctx = f.ctx(prompter.clone());
    let err = session::login(&ctx, args(&f, true)).unwrap_err();
    assert!(
        format!("{err:#}").contains("復旧コードが正しくありません"),
        "{err:#}"
    );
    assert!(
        prompter
            .asked
            .borrow()
            .iter()
            .any(|q| q.starts_with("復旧コード"))
    );
    // 承認を待たない。
    assert!(pauses.borrow().is_empty());
}

#[test]
fn accounts_without_passkeys_log_in_as_before() {
    if crate::keyring::keyring_unavailable() {
        return;
    }
    let f = Fixture::new(Mode::Keyring);
    let pauses = on_pause(f.server.db(), |_, _| {});
    let sk = crate::secret_key::format(&f.sk);
    login(&f, false, &[PASSWORD, &sk]).unwrap();
    assert!(pauses.borrow().is_empty());
}

#[test]
fn only_the_approval_page_of_the_same_server_is_opened() {
    let open = session::approval_page_for_tests;
    assert!(open(
        "https://serk.example.com",
        "https://serk.example.com/login/approve#code=ABCD-EFGH"
    ));
    assert!(open(
        "http://127.0.0.1:8080",
        "http://localhost:8080/login/approve#code=ABCD-EFGH"
    ));
    assert!(!open(
        "http://127.0.0.1:8080",
        "http://localhost:9090/login/approve"
    ));
    assert!(!open(
        "https://serk.example.com",
        "https://evil.example.com/login/approve"
    ));
    assert!(!open("https://serk.example.com", "file:///C:/evil.exe"));
    assert!(!open(
        "https://serk.example.com",
        "https://serk.example.com/other"
    ));
    assert!(!open(
        "https://serk.example.com",
        "https://serk.example.com/login/approve\x1b[2J"
    ));
    assert!(!open(
        "https://serk.example.com",
        "https://serk.example.com.evil.example/login/approve"
    ));
}
