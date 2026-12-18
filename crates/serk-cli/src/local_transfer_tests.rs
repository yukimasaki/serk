//! `serk agent pair-web` の新しい形（#277）のテスト。代わりのブリッジ（[`FakeAgent`]）を
//! サービスモードで使い、端末を開かないことと、失敗しても `--manual` に落ちないことを確かめる。

use clap::Parser as _;
use zeroize::Zeroizing;

use crate::agent::{AgentMode, test_mode};
use crate::local_transfer::{pair_page, pair_web, pair_web_automatic};
use crate::prompt::{PromptError, Prompter};
use crate::session::Ctx;
use crate::state::Mode;
use crate::testing::{FakeAgent, Fixture, Scripted};

/// アカウント ID（22 文字の base64url。16 バイト）。
const ACCOUNT_ID: &str = "AAAAAAAAAAAAAAAAAAAAAA";

/// 端末を開こうとしたら失敗する。新しい形が `/dev/tty` を一度も開かないことの検査に使う。
struct NoTerminal;

impl Prompter for NoTerminal {
    fn hidden(&self, _: &str) -> Result<Zeroizing<String>, PromptError> {
        panic!("端末を開いた")
    }
    fn visible(&self, _: &str) -> Result<String, PromptError> {
        panic!("端末を開いた")
    }
    fn show_secret(&self, _: &str) -> Result<(), PromptError> {
        panic!("端末を開いた")
    }
}

/// ログイン済みで、サービスモードの代わりのブリッジを使う端末。
fn fixture() -> (Fixture, FakeAgent) {
    let mut f = Fixture::new(Mode::Agent);
    f.account.account_id = Some(ACCOUNT_ID.into());
    f.home.save_account(&f.account).unwrap();
    let fake = f.use_fake_agent();
    test_mode::set(AgentMode::Service {
        bridge: fake.script.clone(),
    });
    (f, fake)
}

fn ctx(f: &Fixture) -> Ctx {
    Ctx {
        home: f.home.clone(),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(NoTerminal),
    }
}

/// テストの終わりに、スレッドの動き方を戻す。
fn reset() {
    test_mode::set(AgentMode::User);
    crate::session::PAUSE.with(|p| *p.borrow_mut() = Box::new(|_| {}));
}

#[test]
fn the_url_carries_only_public_values() {
    assert_eq!(
        pair_page("https://example.com", "ID", "B", false),
        "https://example.com/setup/creator-checkpoint#pair=ID&service=B"
    );
    assert_eq!(
        pair_page("http://127.0.0.1:8080", "ID", "B", true),
        "http://127.0.0.1:8080/setup/creator-checkpoint#pair=ID&service=B&replace=1"
    );
}

/// 端末を一度も開かず、状態を照会して登録が済むまで待ち、`--json` は 1 行だけを返す。
#[test]
fn the_new_shape_never_opens_a_terminal_and_reports_json() {
    let (f, fake) = fixture();
    // 2 回は登録の途中で、3 回目に登録済みになる
    std::fs::write(fake.dir.join("pair-pending"), "2").unwrap();
    let line = pair_web_automatic(&ctx(&f), false, true).unwrap();
    assert_eq!(line, r#"{"paired":true}"#);
    let log = fake.log();
    assert_eq!(
        log.iter()
            .filter(|l| l.starts_with("local_pair_begin"))
            .count(),
        1
    );
    assert_eq!(
        log.iter()
            .filter(|l| l.starts_with("local_pair_status"))
            .count(),
        3
    );
    // コードを打つ今の形の要求は送らない
    assert!(!log.iter().any(|l| l.starts_with("local_pair ")));
    let begin = std::fs::read_to_string(fake.dir.join("pair-begin-req")).unwrap();
    let begin: serde_json::Value = serde_json::from_str(&begin).unwrap();
    assert_eq!(begin["cmd"], "local_pair_begin");
    assert_eq!(begin["transfer_account_id"], ACCOUNT_ID);
    assert_eq!(
        begin["transfer_origin"],
        f.account.server.trim_end_matches('/')
    );
    assert!(begin.get("replace_web_pairing").is_none());
    reset();
}

/// `--replace` は要求に `replace_web_pairing` を付ける。
#[test]
fn replace_is_asked_of_the_service() {
    let (f, fake) = fixture();
    pair_web_automatic(&ctx(&f), true, false).unwrap();
    let begin: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fake.dir.join("pair-begin-req")).unwrap())
            .unwrap();
    assert_eq!(begin["replace_web_pairing"], true);
    reset();
}

/// 中止された・期限が切れた要求は、もう一度実行するよう案内して止まる。
#[test]
fn a_gone_request_stops_with_an_explanation() {
    let (f, fake) = fixture();
    fake.flag("pair-gone", true);
    let e = pair_web_automatic(&ctx(&f), false, true).unwrap_err();
    assert!(
        format!("{e:#}")
            .contains("ペアリングが中止されたか、期限が切れました。もう一度実行してください"),
        "{e:#}"
    );
    reset();
}

/// 古いサービス（`local_pair_begin` を知らない）は、更新するよう案内する。
#[test]
fn an_old_service_is_told_to_update() {
    let (f, fake) = fixture();
    fake.flag("old", true);
    let e = pair_web_automatic(&ctx(&f), false, true).unwrap_err();
    assert!(
        format!("{e:#}").contains("Windows の serk を更新してください"),
        "{e:#}"
    );
    reset();
}

/// サービスのエラー（回数の上限・登録済み）は、その文をそのまま見せる。
#[test]
fn service_errors_are_shown_with_their_message() {
    let (f, fake) = fixture();
    std::fs::write(
        fake.dir.join("pair-error"),
        "WebUI のペアリングは登録済みです",
    )
    .unwrap();
    let e = pair_web_automatic(&ctx(&f), false, true).unwrap_err();
    assert!(
        format!("{e:#}").contains("WebUI のペアリングは登録済みです"),
        "{e:#}"
    );
    reset();
}

/// 新しい形が失敗しても、自動でコードを打つ形（端末）に落ちない。
#[test]
fn a_failure_does_not_fall_back_to_the_manual_shape() {
    let (f, fake) = fixture();
    fake.fail("svc", "local_pair_begin", Some("denied"));
    assert!(pair_web_automatic(&ctx(&f), false, true).is_err());
    assert!(!fake.log().iter().any(|l| l.starts_with("local_pair ")));
    reset();
}

/// `--manual` は今までどおり端末からペアリングコードを読む。
#[test]
fn the_manual_shape_still_reads_the_code_from_the_terminal() {
    let (f, _fake) = fixture();
    let prompter = Scripted::new(&[]);
    let ctx = Ctx {
        home: f.home.clone(),
        caller: Default::default(),
        no_sync: false,
        prompter: Box::new(prompter.clone()),
    };
    assert!(pair_web(&ctx, false, false, true).is_err());
    assert_eq!(
        prompter.asked.borrow().as_slice(),
        ["WebUI のペアリングコード: "]
    );
    reset();
}

/// `--manual` と `--json` は一緒に使えない。
#[test]
fn manual_and_json_cannot_be_combined() {
    assert!(crate::Cli::try_parse_from(["serk", "agent", "pair-web"]).is_ok());
    assert!(crate::Cli::try_parse_from(["serk", "agent", "pair-web", "--manual"]).is_ok());
    assert!(crate::Cli::try_parse_from(["serk", "agent", "pair-web", "--json"]).is_ok());
    assert!(
        crate::Cli::try_parse_from(["serk", "agent", "pair-web", "--manual", "--json"]).is_err()
    );
}
