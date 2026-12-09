//! `serk-win-agent.exe selftest`：サービスモードの実機の自己テスト（cargo の feature `dev-tools` のときだけ）。
//!
//! 利用者のセッションで、昇格せずに流す。承認ヘルパー（#41）とブリッジの照合（#42）の代わりに、自分で
//! サービスのパイプにつなぎ、承認の鍵で署名して、流れを確かめる。
//!
//! 署名のたびに、承認ヘルパーと同じ確認のウィンドウ（[`super::confirm`]）を出し、［今回のみ承認］が
//! 押されてから、そのウィンドウを親にして Windows Hello を開く（#100）。WSL から起動された selftest は、
//! 前面に出る権利を起動したときにしか持たず、1 回目の Windows Hello に入力した時点でその権利を失う。
//! ウィンドウを出さずに Windows Hello を開くと、2 回目以降はほかのウィンドウの後ろに出ていた。
//! ボタンのクリックで前面の権利を得てから開けば、毎回前に出せる。
//! ヘルパーを通さずに承認の鍵へ署名を頼む経路は、ADR 0011 の 6 で「残る弱み」として認めているので、
//! この道具があっても守りは弱くならない。それでも配布物には入れない。
//!
//! 確かめること（各段に `[OK]`・`[NG]` を出す。確認のウィンドウと Windows Hello は 6 回出る）：
//!
//! 1. パイプを個別のアクセス権（`FILE_GENERIC_READ | FILE_WRITE_DATA`）で開き、所有者がサービスの SID
//! 2. `ping` が `mode: service`・`enrolled: true`
//! 3. 署名で解錠できる（Windows Hello 1 回目）
//! 4. ロックしてから、使った署名を送り直すと断られる（`denied`）
//! 5. 承認の要求のあとに `lock` すると、その署名は断られる（`locked`。Windows Hello 2 回目）
//! 6. もう一度解錠し（3 回目）、高機密の Vault（[`SELFTEST_VAULT`]）に鍵を預け（4 回目）、その鍵で作った
//!    エンベロープを復号して元の平文に戻る（5 回目）。高機密の Vault にするには、`enroll --policy` で
//!    `res/selftest-policy.json` を置いておく
//! 7. 預けた鍵を消し（6 回目）、ロックする
//!
//! ほかの使い方（実機の手順で使う）：
//!
//! - `selftest unlock`：署名で解錠し、ロックせずに終わる（ログオフでロックされるかの確かめ）
//! - `selftest status`：`status` の応答のうち、ロックの状態を出す
//! - `selftest delete-keys`：承認の鍵（`serk-approval-v1`）と、承認ヘルパーの `--self-check` の鍵を消す（後片付け）
//! - `selftest webview`：WebView2 で、埋め込んだ承認の画面に見本の文面を出す（cargo の feature `webview-ui`
//!   のときだけ。#67 の PR 2）。押したボタンと世代をコンソールに出すだけで、承認も Windows Hello もしない。
//!   `--placeholder` を付けると、外を読まない守りを確かめる仮の画面（PR 1）を出す。窓を閉じると、返した要求・
//!   断った要求などの数を出す

use std::fs::{File, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde_json::{Value, json};
use serk_core::{Aad, SymmetricKey};
use windows::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
use zeroize::{Zeroize, Zeroizing};

use super::confirm::{self, Outcome};
use super::hello;
use super::pipe::{is_named_pipe_client, owner_is_service};
use super::sys::lookup_account_sid;
use crate::approval::{APPROVAL_KEY_NAME, CHOICE_ONCE, signed_message};
use crate::engine::ConfirmText;
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_PIPE_NAME};

/// 自己テストで高機密として扱う Vault（`res/selftest-policy.json`）。
pub const SELFTEST_VAULT: &str = "serk-selftest-prod";
const KEY_ID: &str = "serk-selftest:1";
const ITEM_ID: &str = "selftest-item";

/// `FILE_GENERIC_READ | FILE_WRITE_DATA`（ADR 0011 の 2 の、パイプの開き方）。
const PIPE_ACCESS: u32 = 0x0012_0089 | 0x0000_0002;

struct Client {
    reader: BufReader<File>,
    writer: File,
    failed: usize,
}

fn check(c: &mut Client, label: &str, ok: bool, detail: impl std::fmt::Display) {
    if ok {
        println!("[OK] {label}");
    } else {
        c.failed += 1;
        println!("[NG] {label}: {detail}");
    }
}

impl Client {
    fn call(&mut self, req: &Value) -> Result<Value, String> {
        // 要求と応答の行には鍵や平文が載るので、使い終えたらゼロ化する
        let mut line = Zeroizing::new(req.to_string());
        line.push('\n');
        self.writer
            .write_all(line.as_bytes())
            .map_err(|e| format!("送れません: {e}"))?;
        let mut out = Zeroizing::new(String::new());
        self.reader
            .read_line(&mut out)
            .map_err(|e| format!("受け取れません: {e}"))?;
        serde_json::from_str(&out).map_err(|e| format!("応答を解釈できません: {e}"))
    }

    /// 承認の要求に署名する（確認のウィンドウのあとに Windows Hello が出る）。送り直す要求を返す。
    fn sign(&mut self, req: &Value, resp: &Value) -> Result<Value, String> {
        let a = &resp["error"]["approval"];
        let request = a["request"].as_str().ok_or("承認の要求がありません")?;
        let nonce = a["nonce"].as_str().ok_or("ノンスがありません")?;
        let shown: Value = serde_json::from_str(request).map_err(|e| e.to_string())?;
        let expires_at = shown["expires_at"]
            .as_u64()
            .ok_or("承認の要求に期限がありません")?;
        let text = confirm_text(&shown);
        println!(
            "  承認の要求: {} / {}",
            text.heading,
            text.body.replace('\n', " / ")
        );
        println!(
            "  確認のウィンドウで［今回のみ承認］を押し、Windows Hello で本人確認してください"
        );
        let message = signed_message(request.as_bytes(), CHOICE_ONCE);
        let sig = sign_confirmed(&text, message, expires_at)?;
        let mut resend = req.clone();
        resend["approval"] = json!({
            "nonce": nonce,
            "choice": CHOICE_ONCE,
            "signature": B64.encode(&*sig),
        });
        Ok(resend)
    }

    /// 承認が要れば署名して送り直す。最後の応答と、承認が要ったかを返す。
    fn approved(&mut self, req: &Value) -> Result<(Value, bool), String> {
        let resp = self.call(req)?;
        if resp["error"]["code"] != "approval_required" {
            return Ok((resp, false));
        }
        let mut resend = self.sign(req, &resp)?;
        let r = self.call(&resend);
        scrub(&mut resend);
        Ok((r?, true))
    }
}

/// 承認の要求の `prompt` から、確認のウィンドウの文面を作る（時間付きの許可は出さない）。
fn confirm_text(shown: &Value) -> ConfirmText {
    ConfirmText {
        heading: format!(
            "selftest: {}",
            shown["prompt"]["heading"].as_str().unwrap_or("")
        ),
        body: shown["prompt"]["body"].as_str().unwrap_or("").to_string(),
        approve_label: "今回のみ承認".into(),
        timed_label: None,
    }
}

/// 確認のウィンドウを出し、［今回のみ承認］が押されたら、そのウィンドウを親にして承認の鍵で
/// `message` に署名させる。ボタンのクリックで前面の権利を得てから Windows Hello を開くので、
/// 何回目でも前に出せる（#100）。
///
/// 確認のウィンドウは表示したときから時間を数え、サービスは要求を出したときから数える。承認ヘルパーと
/// 同じく、要求の期限（`expires_at`、UNIX 秒）を過ぎていたら Windows Hello を開かない。
fn sign_confirmed(
    text: &ConfirmText,
    message: Vec<u8>,
    expires_at: u64,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let shown = confirm::confirm(text, move |hwnd, _timed| {
        if unix_now() >= expires_at {
            return Ok(None);
        }
        let key = hello::open_existing(APPROVAL_KEY_NAME)?;
        // 鍵を開く（`OpenAsync`）あいだに期限が過ぎていたら、Windows Hello を開かない
        if unix_now() >= expires_at {
            return Ok(None);
        }
        hello::sign(&key, Some(hwnd), &message).map(Some)
    })
    .map_err(|m| format!("確認のウィンドウを出せません: {m}"))?;
    match shown {
        Outcome::Approved {
            result: Ok(Some(sig)),
        } => Ok(sig),
        Outcome::Approved { result: Ok(None) } => Err(
            "承認の要求の期限が切れました（確認のウィンドウを早めに押して、流し直してください）"
                .into(),
        ),
        Outcome::Approved { result: Err(e) } => Err(e.message),
        Outcome::Denied(why) => Err(format!("確認のウィンドウで承認されませんでした（{why}）")),
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

/// 要求の中の Vault 鍵（`material`）をゼロ化する（`serde_json::Value` は破棄時にゼロ化しないため）。
fn scrub(req: &mut Value) {
    if let Some(Value::String(s)) = req.get_mut("material") {
        s.zeroize();
    }
}

/// 承認ヘルパーの `--self-check` の鍵。
const SELF_CHECK_KEY_NAME: &str = "serk-approval-selfcheck-v1";

pub fn main(args: &[String]) -> ExitCode {
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => run(),
        ["unlock"] => unlock_only(),
        ["status"] => status_only(),
        ["delete-keys"] => delete_keys(),
        #[cfg(feature = "webview-ui")]
        ["webview"] => webview_preview(super::webview::PreviewUi::Approval),
        #[cfg(feature = "webview-ui")]
        ["webview", "--placeholder"] => webview_preview(super::webview::PreviewUi::Placeholder),
        _ => Err(
            "使い方: serk-win-agent.exe selftest [unlock | status | delete-keys | webview [--placeholder]]"
                .into(),
        ),
    };
    match r {
        Ok(0) => {
            println!("すべて OK");
            ExitCode::SUCCESS
        }
        Ok(n) => {
            println!("NG が {n} 件あります");
            ExitCode::from(3)
        }
        Err(e) => {
            eprintln!("serk-win-agent selftest: {e}");
            ExitCode::FAILURE
        }
    }
}

/// サービスのパイプにつなぎ、所有者を確かめる。
fn connect() -> Result<Client, String> {
    let pipe = OpenOptions::new()
        .access_mode(PIPE_ACCESS)
        .security_qos_flags(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0)
        .open(SERVICE_PIPE_NAME)
        .map_err(|e| format!("サービスのパイプを開けません（サービスは動いていますか）: {e}"))?;
    if !is_named_pipe_client(&pipe) {
        return Err("開いたものが Named Pipe ではありません".into());
    }
    let service = lookup_account_sid(SERVICE_ACCOUNT)?;
    if !owner_is_service(&pipe, &service)? {
        return Err("パイプの所有者がサービスの SID ではないので、何も送りません".into());
    }
    // 鍵が無いことを、何も送らないうちに知らせる
    hello::open_existing(APPROVAL_KEY_NAME).map_err(|e| e.message)?;
    Ok(Client {
        reader: BufReader::new(pipe.try_clone().map_err(|e| e.to_string())?),
        writer: pipe,
        failed: 0,
    })
}

fn unlock_only() -> Result<usize, String> {
    let mut c = connect()?;
    let (v, _) = c.approved(&json!({"v": 2, "cmd": "unlock"}))?;
    check(&mut c, "解錠できる", v["result"]["unlocked"] == true, &v);
    Ok(c.failed)
}

fn status_only() -> Result<usize, String> {
    let mut c = connect()?;
    let v = c.call(&json!({"v": 2, "cmd": "status"}))?;
    let locked = v["result"]["locked"]
        .as_bool()
        .ok_or_else(|| format!("status の応答が想定と違います: {v}"))?;
    println!("{}", if locked { "ロック中" } else { "解錠中" });
    Ok(0)
}

/// 後片付け：`--self-check` の鍵を消す。承認の鍵（`serk-approval-v1`）は、サービスが SCM に登録されていない
/// （`service uninstall` のあと）ときだけ消す。登録したままの鍵を消すと、`enroll --recreate` で登録し直すまで
/// 解錠できなくなるため。
fn delete_keys() -> Result<usize, String> {
    use windows::Security::Credentials::KeyCredentialManager;
    let mut names = vec![SELF_CHECK_KEY_NAME];
    if super::svcctl::is_registered()? {
        println!(
            "サービスが登録されているので、承認の鍵 {APPROVAL_KEY_NAME} は消しません（先に service uninstall）"
        );
    } else {
        names.push(APPROVAL_KEY_NAME);
    }
    for name in names {
        match KeyCredentialManager::DeleteAsync(&windows::core::HSTRING::from(name))
            .and_then(|op| op.join())
        {
            Ok(()) => println!("Windows Hello の鍵 {name} を消しました"),
            Err(e) => println!("Windows Hello の鍵 {name} は消せません（無いかもしれません）: {e}"),
        }
    }
    Ok(0)
}

fn run() -> Result<usize, String> {
    // 1. パイプ（所有者がサービスの SID でなければ、connect が何も送らずに止まる）
    let mut c = connect()?;
    check(&mut c, "1 パイプの所有者がサービスの SID", true, "");
    let r = steps(&mut c);
    // 途中で失敗しても（Windows Hello を取り消したなど）、解錠したままにしない。接続がアイドルの期限で
    // 切れていたら、所有者を確かめた新しい接続でロックし直す
    let locked = lock(&mut c) || connect().map(|mut n| lock(&mut n)).unwrap_or(false);
    if !locked {
        println!(
            "[NG] ロックできませんでした（serk-win-agent.exe selftest status で確かめてください）"
        );
        c.failed += 1;
    }
    r.map(|()| c.failed)
}

/// ロックを送り、ロックしたと応答されたら真。
fn lock(c: &mut Client) -> bool {
    c.call(&json!({"v": 2, "cmd": "lock"}))
        .is_ok_and(|v| v["result"]["locked"] == true)
}

fn steps(c: &mut Client) -> Result<(), String> {
    // 2. ping
    let v = c.call(&json!({"v": 2, "cmd": "ping"}))?;
    let ok = v["result"]["mode"] == "service" && v["result"]["enrolled"] == true;
    check(c, "2 ping が mode: service・enrolled: true", ok, &v);
    if !ok {
        return Ok(());
    }

    // 3〜4. 解錠と、同じ署名の送り直し
    c.call(&json!({"v": 2, "cmd": "lock"}))?;
    let unlock = json!({"v": 2, "cmd": "unlock"});
    let first = c.call(&unlock)?;
    check(
        c,
        "3a 解錠に承認の要求が返る",
        first["error"]["code"] == "approval_required",
        &first,
    );
    let signed = c.sign(&unlock, &first)?;
    let v = c.call(&signed)?;
    check(
        c,
        "3b 署名で解錠できる",
        v["result"]["unlocked"] == true,
        &v,
    );
    // 解錠中の unlock は署名を確かめずに already_unlocked を返すので、ロックしてから送り直す
    c.call(&json!({"v": 2, "cmd": "lock"}))?;
    let v = c.call(&signed)?;
    check(
        c,
        "4 使った署名の送り直しは断られる",
        v["error"]["code"] == "denied",
        &v,
    );

    // 5. 承認の要求のあとに lock
    c.call(&json!({"v": 2, "cmd": "lock"}))?;
    let pending = c.call(&unlock)?;
    let signed = c.sign(&unlock, &pending)?;
    c.call(&json!({"v": 2, "cmd": "lock"}))?;
    let v = c.call(&signed)?;
    check(
        c,
        "5 承認の要求のあとに lock すると、その署名は断られる",
        v["error"]["code"] == "locked",
        &v,
    );

    // 6. 解錠し直し、高機密の Vault に鍵を預けて復号する
    let (v, _) = c.approved(&unlock)?;
    check(
        c,
        "6a もう一度解錠できる",
        v["result"]["unlocked"] == true,
        &v,
    );
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(&mut *raw).map_err(|_| "乱数を取れません".to_string())?;
    let vault_key = SymmetricKey::from_bytes(*raw);
    let mut store = json!({
        "v": 2, "cmd": "store_key", "key_id": KEY_ID, "vault_id": SELFTEST_VAULT,
        "material": B64.encode(*raw), "persist": false,
    });
    let stored = c.approved(&store);
    scrub(&mut store);
    let (v, prompted) = stored?;
    check(c, "6b 鍵を預けられる", v["result"]["stored"] == true, &v);
    check(
        c,
        "6c 高機密の Vault なので承認が要った（要らなければ enroll --policy を確かめる）",
        prompted && v["result"]["via"] == "prompt",
        &v,
    );
    let plaintext = b"serk selftest";
    let env = serk_core::encrypt(
        &vault_key,
        plaintext,
        &Aad::item(SELFTEST_VAULT, ITEM_ID, 1),
    )
    .map_err(|e| e.to_string())?;
    let decrypt = json!({
        "v": 2, "cmd": "decrypt", "key_id": KEY_ID, "item_id": ITEM_ID,
        "revision": 1, "envelope": env.to_string(),
    });
    let (v, prompted) = c.approved(&decrypt)?;
    check(
        c,
        "6d 高機密の Vault の復号に承認が要り、預けた鍵で元の平文に戻る",
        prompted && v["result"]["plaintext"] == B64.encode(plaintext),
        &v,
    );

    // 7. 片付け
    let (v, prompted) = c.approved(&json!({"v": 2, "cmd": "forget_keys", "key_ids": [KEY_ID]}))?;
    check(
        c,
        "7a 高機密の Vault の鍵を消すのに承認が要り、消せる",
        prompted && v["result"]["forgotten"] == 1 && v["result"]["via"] == "prompt",
        &v,
    );
    let v = c.call(&json!({"v": 2, "cmd": "lock"}))?;
    check(c, "7b ロックできる", v["result"]["locked"] == true, &v);
    Ok(())
}

/// WebView2 の仮の画面を出し、窓が閉じたら数を出す（#67 の PR 1）。
#[cfg(feature = "webview-ui")]
fn webview_preview(ui: super::webview::PreviewUi) -> Result<usize, String> {
    use super::webview::PreviewUi;
    match ui {
        PreviewUi::Approval => println!(
            "WebView2 で承認の画面（見本）を出します。ボタンやキーを押すと、押したボタンがここに出ます。\
             確かめたら窓を閉じてください"
        ),
        PreviewUi::Placeholder => println!(
            "WebView2 の仮の画面を出します。画面の指示どおりに確かめてから、窓を閉じてください"
        ),
    }
    let r = super::webview::preview(ui)?;
    println!("[OK] WebView2 の実行環境: {}", r.runtime_version);
    println!("  返した要求: {}", r.served);
    println!("  断った要求: {}", r.denied);
    println!("  取り消したナビゲーション: {}", r.navigations_canceled);
    println!("  開かせなかった新しい窓: {}", r.new_windows_blocked);
    println!("  取り消したダウンロード: {}", r.downloads_canceled);
    println!("  断った権限の要求: {}", r.permissions_denied);
    match &r.failure_report_folder {
        Some(f) => println!("  クラッシュダンプのフォルダ: {f}"),
        None => println!("  クラッシュダンプのフォルダ: 取れません（実行環境が古い）"),
    }
    // 画面を出せなかった・落ちた・応答を設定できなかったことは、失敗として数える
    let mut failed = 0;
    match r.entry_loaded {
        Some(true) => println!("[OK] 仮の画面を読み込めた"),
        Some(false) => {
            failed += 1;
            println!("[NG] 仮の画面を読み込めませんでした");
        }
        None => {
            failed += 1;
            println!("[NG] 仮の画面の読み込みが終わる前に窓が閉じました");
        }
    }
    if r.process_failures == 0 {
        println!("[OK] 実行環境のプロセスの異常は無かった");
    } else {
        failed += 1;
        println!("[NG] 実行環境のプロセスの異常: {} 回", r.process_failures);
    }
    if r.response_failures == 0 {
        println!("[OK] すべての要求に応答を設定できた");
    } else {
        failed += 1;
        println!(
            "[NG] 応答を設定できなかった要求: {} 件",
            r.response_failures
        );
    }
    match ui {
        // 仮の画面には、同じオリジンの埋め込んでいないパスの画像があるので、403 を返したはず
        PreviewUi::Placeholder if r.denied == 0 => {
            failed += 1;
            println!("[NG] 埋め込んでいないパスへの要求を 1 件も断っていません");
        }
        // 承認の画面は、読み込めたら ready を送ってくる
        PreviewUi::Approval if r.messages == 0 => {
            failed += 1;
            println!("[NG] 承認の画面から ready が届きませんでした");
        }
        PreviewUi::Approval if r.sample_failures > 0 => {
            failed += 1;
            println!(
                "[NG] 見本の文面・ガード・タイマー・フォーカスのどれかに失敗しました（{} 回）",
                r.sample_failures
            );
        }
        PreviewUi::Approval => println!(
            "[OK] 承認の画面から {} 件のメッセージを受け取った",
            r.messages
        ),
        PreviewUi::Placeholder => {}
    }
    Ok(failed)
}
