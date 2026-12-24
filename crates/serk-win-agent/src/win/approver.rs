//! `serk-approver.exe` の本体：サービスモードの承認ヘルパー（ADR 0011 の 3）。
//!
//! ブリッジが、サービスの `approval_required` を受けたときに起動する。stdin から承認の要求
//! （[`HelperRequest`]）を 1 行読み、確かめてから確認のウィンドウ（[`super::confirm`]）に文面を出す。
//! 利用者が承認のボタンを押したら、そのウィンドウを親にして、登録済みの承認の鍵
//! （[`APPROVAL_KEY_NAME`]）で署名させ、結果（[`HelperReply`]）を stdout に 1 行書く。
//!
//! - 文面と署名の範囲は、正規化した要求からだけ取る（[`check_request`]）
//! - 承認の鍵は `OpenAsync` で開くだけで、作らない（作り直すと、サービスに登録した公開鍵と合わなくなる）
//! - 署名させる直前にも、要求の期限を確かめる
//!
//! 使い方：
//! - `serk-approver.exe`：ブリッジから起動される（stdin・stdout に 1 行ずつ）
//! - `serk-approver.exe --self-check`：実機の確かめ。自分あての承認の要求を作り、確認のウィンドウと
//!   Windows Hello で署名させ、その署名をサービスと同じ検証（`rsa` crate）で確かめる。承認の鍵には
//!   触れず、確かめ専用の鍵（[`SELF_CHECK_KEY_NAME`]。無ければ作る）を使う
//! - `serk-approver.exe --public-key`：承認の鍵の公開鍵（SubjectPublicKeyInfo の DER を base64）を出す
//!
//! 終了コード：0 結果を書いた（承認・拒否・失敗のどれでも）、1 入出力の失敗、2 引数の誤り、
//! 3 `--self-check` の検証に失敗した

use std::io::{BufRead, Read, Write};
use std::process::ExitCode;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use windows::Win32::Foundation::HWND;

use super::confirm::{self, Outcome};
use super::hello;
use super::sys::current_user_sid_string;
use crate::approval::{
    APPROVAL_KEY_NAME, ApprovalKey, ApprovalProof, Issue, PendingTable, Subject, choices_for,
};
use crate::approver::{
    CheckedRequest, HelperOutcome, HelperReply, HelperRequest, MAX_HELPER_LINE, challenge_in_reply,
    check_request,
};
use crate::confirm_text::{ConfirmOperation, ConfirmText, TimedText};
use crate::protocol::{DenyReason, ErrorCode, Response, SERVICE_PROTOCOL_VERSION};
use crate::service::PlatformError;

/// `--self-check` で使う、確かめ専用の Windows Hello の鍵の名前。
pub const SELF_CHECK_KEY_NAME: &str = "serk-approval-selfcheck-v1";

const USAGE: &str = "使い方: serk-approver.exe [--self-check | --public-key]";

pub fn main() -> ExitCode {
    // WinRT のファクトリーのキャッシュが、ほかの部品の MTA の解体で無効にならないように（sys::keep_mta）
    super::sys::keep_mta();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let r = match args.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        [] => serve(),
        ["--self-check"] => self_check(),
        ["--public-key"] => print_public_key(),
        ["-h" | "--help"] => Err((2, USAGE.to_string())),
        _ => Err((2, format!("不明な引数です\n{USAGE}"))),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("serk-approver: {msg}");
            ExitCode::from(code)
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(u64::MAX)
}

fn denied(reason: DenyReason) -> HelperOutcome {
    HelperOutcome::Denied {
        reason: reason.as_str().to_string(),
    }
}

fn failed(code: ErrorCode, message: impl Into<String>) -> HelperOutcome {
    HelperOutcome::Failed {
        code: code.as_str().to_string(),
        message: message.into(),
    }
}

/// ブリッジから起動されたとき：stdin の 1 行を承認し、結果を stdout に 1 行書く。
fn serve() -> Result<(), (u8, String)> {
    let mut line = Vec::new();
    std::io::stdin()
        .lock()
        .take(MAX_HELPER_LINE as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|e| (1, format!("stdin を読めません: {e}")))?;
    let outcome = if line.len() > MAX_HELPER_LINE {
        failed(ErrorCode::BadRequest, "承認の要求が大きすぎます")
    } else {
        match HelperRequest::parse(&line) {
            Ok(req) => approve(&req, APPROVAL_KEY_NAME, false),
            Err(m) => failed(ErrorCode::BadRequest, m),
        }
    };
    let mut out = std::io::stdout().lock();
    out.write_all(&HelperReply::new(outcome).to_line())
        .and_then(|()| out.flush())
        .map_err(|e| (1, format!("stdout に書けません: {e}")))
}

/// 本人確認の関数の結果。
enum Signed {
    Done { choice: String, signature: Vec<u8> },
    Expired,
}

/// 承認の要求を確かめ、確認のウィンドウを出し、承認されたら `key_name` の鍵で署名させる。
///
/// `create` なら、鍵が無ければ作る（`--self-check` の確かめ専用の鍵だけ）。
fn approve(req: &HelperRequest, key_name: &str, create: bool) -> HelperOutcome {
    let sid = match current_user_sid_string() {
        Ok(s) => s,
        Err(m) => return failed(ErrorCode::Internal, m),
    };
    let checked = match check_request(req, &sid, unix_now()) {
        Ok(c) => c,
        Err(m) => return failed(ErrorCode::BadRequest, m),
    };
    // 鍵が無いことを、確認のウィンドウを出す前に知らせる（画面を出してから断らない）
    if !create {
        if let Err(e) = hello::open_existing(key_name) {
            return failed(e.code, e.message);
        }
    }
    let text = checked.text.clone();
    let key_name = key_name.to_string();
    let shown = confirm::confirm(&text, move |hwnd, timed| {
        sign_checked(&checked, &sid, &key_name, create, hwnd, timed)
    });
    match shown {
        Ok(Outcome::Approved {
            result: Ok(Signed::Done { choice, signature }),
        }) => HelperOutcome::Approved {
            choice,
            signature: B64.encode(&signature),
        },
        Ok(Outcome::Approved {
            result: Ok(Signed::Expired),
        }) => denied(DenyReason::Timeout),
        Ok(Outcome::Approved { result: Err(e) }) if e.code == ErrorCode::Denied => {
            denied(e.reason.unwrap_or(DenyReason::HelloCanceled))
        }
        Ok(Outcome::Approved { result: Err(e) }) => failed(e.code, e.message),
        Ok(Outcome::Denied("worker_failed")) => failed(
            ErrorCode::Internal,
            "本人確認のスレッドを起動できませんでした",
        ),
        Ok(Outcome::Denied("timeout")) => denied(DenyReason::Timeout),
        Ok(Outcome::Denied(_)) => denied(DenyReason::Rejected),
        Err(m) => failed(
            ErrorCode::Internal,
            format!("確認のウィンドウを出せません: {m}"),
        ),
    }
}

/// 確認のウィンドウで承認のボタンが押されたあとに、`hwnd` を親にして署名させる。
fn sign_checked(
    checked: &CheckedRequest,
    sid: &str,
    key_name: &str,
    create: bool,
    hwnd: HWND,
    timed: bool,
) -> Result<Signed, PlatformError> {
    let (choice, message) = checked.choice_and_message(timed).ok_or_else(|| {
        PlatformError::new(
            ErrorCode::Internal,
            "提示していない時間付きの許可が選ばれました",
        )
    })?;
    // 確認のウィンドウを出しているあいだに期限が過ぎていたら、署名させない
    if unix_now() >= checked.expires_at {
        return Ok(Signed::Expired);
    }
    let credential = if create {
        hello::open_or_create(sid, key_name, Some(hwnd))?.0
    } else {
        hello::open_existing(key_name)?
    };
    // 鍵を開く（`OpenAsync`、鍵の作成）あいだに期限が過ぎていたら、Windows Hello を開かない
    if unix_now() >= checked.expires_at {
        return Ok(Signed::Expired);
    }
    let signature = hello::sign(&credential, Some(hwnd), &message)?;
    Ok(Signed::Done {
        choice,
        signature: signature.to_vec(),
    })
}

fn print_public_key() -> Result<(), (u8, String)> {
    let credential = hello::open_existing(APPROVAL_KEY_NAME).map_err(|e| (1, e.message))?;
    let der = hello::public_key_spki(&credential).map_err(|e| (1, e.message))?;
    println!("{}", B64.encode(der));
    Ok(())
}

/// 実機の確かめ：自分あての承認の要求を、サービスと同じ部品で作って署名させ、サービスと同じ
/// 検証で確かめる。ブリッジとの受け渡し（応答の書き換え）も同じ関数を通す。
fn self_check() -> Result<(), (u8, String)> {
    let sid = current_user_sid_string().map_err(|e| (1, e))?;
    let mut text = ConfirmText::new(
        ConfirmOperation::SelfCheck,
        "承認ヘルパーの動作確認",
        "許可",
    );
    text.timed = Some(TimedText {
        label: "1 分間".into(),
        scope: "動作確認".into(),
        caution: "動作確認のみ".into(),
    });
    let mut table = PendingTable::default();
    let now = Instant::now();
    let challenge = table
        .issue(
            now,
            Issue {
                user_sid: &sid,
                service_instance: "self-check",
                subject: Subject::unlock(),
                prompt: &text,
                choices: choices_for(Some(Duration::from_secs(60))),
                lock_epoch: 0,
                generation: None,
            },
        )
        .map_err(|e| (1, e))?;
    let reply =
        Response::approval_required(Some(1), challenge).to_line_version(SERVICE_PROTOCOL_VERSION);
    let found =
        challenge_in_reply(&reply).ok_or((3, "承認の要求を見つけられません".to_string()))?;
    let outcome = approve(&found.request, SELF_CHECK_KEY_NAME, true);
    println!("ヘルパーの結果: {}", outcome_summary(&outcome));
    let rewritten = crate::approver::reply_with_outcome(&found, Ok(outcome));
    let v: serde_json::Value = serde_json::from_slice(&rewritten)
        .map_err(|e| (3, format!("応答を解釈できません: {e}")))?;
    let p = &v["error"]["approval"]["proof"];
    let (Some(nonce), Some(choice), Some(sig)) = (
        p["nonce"].as_str(),
        p["choice"].as_str(),
        p["signature"].as_str(),
    ) else {
        return Err((
            3,
            format!("署名を得られませんでした: {}", v["error"]["message"]),
        ));
    };
    let proof = ApprovalProof {
        nonce: nonce.to_string(),
        choice: choice.to_string(),
        signature: B64
            .decode(sig)
            .map_err(|_| (3, "署名が base64 ではありません".to_string()))?,
    };
    let credential = hello::open_existing(SELF_CHECK_KEY_NAME).map_err(|e| (3, e.message))?;
    let der = hello::public_key_spki(&credential).map_err(|e| (3, e.message))?;
    let key = ApprovalKey::from_spki_der(&der).map_err(|e| (3, e))?;
    let pending = table
        .take(&proof.nonce, Instant::now())
        .map_err(|e| (3, e.message().to_string()))?;
    match crate::approval::verify(&pending, &key, &proof, &Subject::unlock(), 0, None) {
        Ok(timed) => {
            println!(
                "OK: Windows Hello の署名（{} バイト）を、公開鍵（SubjectPublicKeyInfo、{} バイト）で\
                 RSASSA-PKCS1-v1_5・SHA-256 として検証できました（choice = {choice}、時間付き = {timed}）",
                proof.signature.len(),
                der.len()
            );
            Ok(())
        }
        Err(e) => Err((3, format!("検証に失敗しました: {}", e.message()))),
    }
}

fn outcome_summary(o: &HelperOutcome) -> String {
    match o {
        HelperOutcome::Approved { choice, .. } => format!("承認（{choice}）"),
        HelperOutcome::Denied { reason } => format!("拒否（{reason}）"),
        HelperOutcome::Failed { code, message } => format!("失敗（{code}: {message}）"),
    }
}
