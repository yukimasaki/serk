//! 承認ヘルパー（`serk-approver.exe`）とブリッジのあいだの受け渡し（ADR 0011 の 3。OS に依存しない層）。
//!
//! ```text
//! CLI ─▶ ブリッジ ─▶ サービス：承認が要る要求
//! CLI ◀─ ブリッジ ◀─ サービス：approval_required（error.approval に承認の要求）
//!          │ ブリッジが応答を見つけ、同じフォルダの serk-approver.exe を起動する
//!          ├─▶ ヘルパー（stdin）：承認の要求（[`HelperRequest`]、1 行）
//!          ◀── ヘルパー（stdout）：署名か拒否（[`HelperReply`]、1 行）
//! CLI ◀─ ブリッジ：approval_required に error.approval.proof（nonce・choice・signature）を添えた応答
//! CLI ─▶ ブリッジ ─▶ サービス：同じ要求に approval（proof）を付けて送り直す
//! ```
//!
//! - ヘルパーは、画面に出す文面も、署名する範囲も、正規化した要求（`request` のバイト列）からだけ取る。
//!   `request` の外にある `nonce`・`choices` は、`request` の中の値と一致しなければ断る
//!   （[`check_request`]）。署名するのは [`crate::approval::signed_message`]
//! - ヘルパーは、正規化した要求の利用者の SID が自分の SID と違うとき、期限が過ぎたとき、要求の形の
//!   名前が [`crate::approval::REQUEST_FORMAT`] でないときに断る
//! - ブリッジは、v2（サービスモード）の `approval_required` の応答だけを扱う（[`challenge_in_reply`]）。
//!   応答を書き換えるときは、ヘルパーが返した `choice` が提示した選択肢にあることを確かめる
//!   （[`reply_with_outcome`]）

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use std::time::Duration;

use crate::approval::{
    APPROVAL_TTL, CHOICE_ONCE, EXTENSION_REQUEST_FORMAT, MAX_SIGNATURE_LEN, REQUEST_FORMAT,
    signed_message_for,
};
use crate::engine::ConfirmText;
use crate::protocol::{DenyReason, ErrorCode, Response, SERVICE_PROTOCOL_VERSION};

/// 承認ヘルパーの実行ファイルの名前（ブリッジと同じフォルダに置く）。
pub const APPROVER_EXE: &str = "serk-approver.exe";
/// ブリッジとヘルパーのあいだの受け渡しの版。
pub const HELPER_VERSION: u32 = 1;
/// 正規化した要求の上限（バイト）。サービスが作る要求は数 KiB に収まる。
pub const MAX_REQUEST_LEN: usize = 32 * 1024;
/// ブリッジとヘルパーのあいだの 1 行の上限（バイト）。
pub const MAX_HELPER_LINE: usize = 64 * 1024;
/// 時間付きの許可の選択肢の接頭辞（`grant:<秒>`）。
const GRANT_PREFIX: &str = "grant:";
/// ヘルパーの文を応答に写すときの上限（文字）。
const MAX_MESSAGE_CHARS: usize = 300;

/// ブリッジがヘルパーに渡す、承認の要求（サービスの `error.approval` と同じ中身）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperRequest {
    pub v: u32,
    /// 正規化した要求（JSON の文字列）。このバイト列に署名させる。
    pub request: String,
    pub nonce: String,
    pub choices: Vec<String>,
    pub expires_in_secs: u64,
}

/// ヘルパーの結果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
pub enum HelperOutcome {
    /// 利用者が承認し、Windows Hello で署名した。`signature` は base64。
    Approved { choice: String, signature: String },
    /// 承認されなかった。署名していない。`reason` は [`DenyReason`] の表記（`rejected`・`timeout`・
    /// `hello_canceled`・`hello_failed`・`no_window`）。
    Denied { reason: String },
    /// 署名できなかった。`code` はプロトコルのエラーの種別（`hello_unavailable`・`bad_request`・`internal`）。
    Failed { code: String, message: String },
}

/// ヘルパーが stdout に書く 1 行。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperReply {
    pub v: u32,
    #[serde(flatten)]
    pub outcome: HelperOutcome,
}

impl HelperReply {
    pub fn new(outcome: HelperOutcome) -> Self {
        Self {
            v: HELPER_VERSION,
            outcome,
        }
    }

    /// 改行で終わる 1 行にする。
    pub fn to_line(&self) -> Vec<u8> {
        let mut v = serde_json::to_vec(self).unwrap_or_else(|_| {
            br#"{"v":1,"result":"failed","code":"internal","message":"serialize"}"#.to_vec()
        });
        v.push(b'\n');
        v
    }

    /// ヘルパーが書いた 1 行を読む。版が違う・形が違うなら `Err`。
    pub fn parse(line: &[u8]) -> Result<Self, String> {
        let r: Self = serde_json::from_slice(trim_ascii(line))
            .map_err(|_| "承認ヘルパーの出力を解釈できません".to_string())?;
        if r.v != HELPER_VERSION {
            return Err(format!("承認ヘルパーの版が違います（{}）", r.v));
        }
        Ok(r)
    }
}

impl HelperRequest {
    /// 改行で終わる 1 行にする。
    pub fn to_line(&self) -> Result<Vec<u8>, String> {
        let mut v = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        v.push(b'\n');
        Ok(v)
    }

    /// ブリッジが書いた 1 行を読む。
    pub fn parse(line: &[u8]) -> Result<Self, String> {
        let r: Self = serde_json::from_slice(trim_ascii(line))
            .map_err(|_| "承認の要求を解釈できません".to_string())?;
        if r.v != HELPER_VERSION {
            return Err(format!("承認の要求の版が違います（{}）", r.v));
        }
        Ok(r)
    }
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &b[start..end.max(start)]
}

/// 正規化した要求のうち、ヘルパーが読むところ（ほかのフィールドは読み飛ばす）。
///
/// 同じキーが 2 回あれば serde が断る（画面に出した値と、別の読み方の値が食い違わないように）。
#[derive(Deserialize)]
struct CanonicalView {
    format: String,
    user_sid: String,
    nonce: String,
    expires_at: u64,
    choices: Vec<String>,
    prompt: PromptView,
}

#[derive(Deserialize)]
struct PromptView {
    heading: String,
    body: String,
    approve_label: String,
    timed_label: Option<String>,
}

/// 確かめた承認の要求：画面に出す文面と、署名する範囲。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedRequest {
    /// 確認のウィンドウに出す文面（正規化した要求の `prompt` から作る）。
    pub text: ConfirmText,
    /// 時間付きの許可の選択肢（`grant:<秒>`）。提示されていなければ `None`。
    pub timed_choice: Option<String>,
    /// 正規化した要求の期限（UNIX 時刻の秒）。ヘルパーは署名させる直前にも確かめる。
    pub expires_at: u64,
    /// 正規化した要求の形の名前（[`REQUEST_FORMAT`] か [`EXTENSION_REQUEST_FORMAT`]）。署名の区切りを決める。
    pub format: &'static str,
    request: Vec<u8>,
}

impl CheckedRequest {
    /// 利用者が選んだボタン（`timed` なら時間付き）から、`choice` と署名させるバイト列を作る。
    /// 時間付きの許可を提示していないのに `timed` なら `None`。
    pub fn choice_and_message(&self, timed: bool) -> Option<(String, Vec<u8>)> {
        let choice = if timed {
            self.timed_choice.clone()?
        } else {
            CHOICE_ONCE.to_string()
        };
        let message = signed_message_for(self.format, &self.request, &choice)?;
        Some((choice, message))
    }
}

/// 選択肢の形：`["once"]` か `["once","grant:<1 以上の秒>"]`。時間付きがあれば、その値を返す。
fn timed_choice_of(choices: &[String]) -> Result<Option<String>, String> {
    match choices {
        [once] if once == CHOICE_ONCE => Ok(None),
        [once, grant] if once == CHOICE_ONCE => {
            let secs = grant
                .strip_prefix(GRANT_PREFIX)
                .filter(|s| !s.is_empty() && s.len() <= 10 && s.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|s| s.parse::<u64>().ok())
                .filter(|&s| s > 0 && !grant.starts_with("grant:0"));
            match secs {
                Some(_) => Ok(Some(grant.clone())),
                None => Err("時間付きの許可の選択肢の形が違います".into()),
            }
        }
        _ => Err("許可の範囲の選択肢の形が違います".into()),
    }
}

/// 承認の要求を確かめ、画面に出す文面と署名する範囲を返す（ヘルパーが使う）。
///
/// `own_sid` はヘルパーを動かしている利用者の SID、`now_unix` はいまの UNIX 時刻（秒）。
pub fn check_request(
    req: &HelperRequest,
    own_sid: &str,
    now_unix: u64,
) -> Result<CheckedRequest, String> {
    if req.request.len() > MAX_REQUEST_LEN {
        return Err("承認の要求が大きすぎます".into());
    }
    let view: CanonicalView = serde_json::from_str(&req.request)
        .map_err(|_| "正規化した要求を解釈できません".to_string())?;
    let format = match view.format.as_str() {
        REQUEST_FORMAT => REQUEST_FORMAT,
        EXTENSION_REQUEST_FORMAT => EXTENSION_REQUEST_FORMAT,
        _ => {
            return Err(format!(
                "知らない形の承認の要求です（{}）",
                view.format.chars().take(64).collect::<String>()
            ));
        }
    };
    if view.user_sid != own_sid {
        return Err("ほかの利用者あての承認の要求です".into());
    }
    if view.nonce != req.nonce {
        return Err("承認の要求のノンスが、正規化した要求と違います".into());
    }
    if view.choices != req.choices {
        return Err("承認の要求の選択肢が、正規化した要求と違います".into());
    }
    if now_unix >= view.expires_at {
        return Err("承認の要求の期限が切れています".into());
    }
    let timed_choice = timed_choice_of(&view.choices)?;
    let p = view.prompt;
    if p.heading.trim().is_empty() || p.approve_label.trim().is_empty() {
        return Err("承認の要求に、見出しかボタンの文がありません".into());
    }
    // 時間付きのボタンは、時間付きの許可を提示したときだけ出す
    let timed_label = match (&timed_choice, p.timed_label) {
        (Some(_), Some(l)) if !l.trim().is_empty() => Some(l),
        _ => None,
    };
    Ok(CheckedRequest {
        text: ConfirmText {
            heading: p.heading,
            body: p.body,
            approve_label: p.approve_label,
            timed_label: timed_label.clone(),
        },
        // ボタンを出さない時間付きの許可は、選ばせない
        timed_choice: timed_choice.filter(|_| timed_label.is_some()),
        expires_at: view.expires_at,
        format,
        request: req.request.as_bytes().to_vec(),
    })
}

/// ブリッジがつないだパイプの所有者を、何で確かめたか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeOwner {
    /// 所有者がいまの利用者（user モードのパイプ）。同じユーザーのコードも作れる。
    CurrentUser,
    /// 所有者がサービスの SID（`NT SERVICE\serk-agent`）だと確かめた（サービスモード、#42 で使う）。
    Service,
}

impl PipeOwner {
    /// 承認ヘルパーを起動してよいか。所有者をサービスの SID と照合した接続だけ。
    ///
    /// 照合していない接続の応答で起動すると、正規のサービスか分からない相手の文面で、利用者に
    /// 承認と Windows Hello の操作を求めることになる（ADR 0011 の 2）。
    pub fn may_run_approver(self) -> bool {
        self == PipeOwner::Service
    }
}

/// ヘルパーを待つ長さ：要求の残りの秒数（[`APPROVAL_TTL`] で切り詰める）に `grace` を足したもの。
pub fn approver_wait_limit(expires_in_secs: u64, grace: Duration) -> Duration {
    Duration::from_secs(expires_in_secs.min(APPROVAL_TTL.as_secs())).saturating_add(grace)
}

/// サービスの応答のうち、ブリッジが読むところ（`result` は読まない）。
#[derive(Deserialize)]
struct ReplyView {
    v: u32,
    #[serde(default)]
    id: Option<u64>,
    ok: bool,
    #[serde(default)]
    error: Option<ErrorView>,
}

#[derive(Deserialize)]
struct ErrorView {
    code: String,
    #[serde(default)]
    approval: Option<ChallengeView>,
}

#[derive(Deserialize)]
struct ChallengeView {
    request: String,
    nonce: String,
    choices: Vec<String>,
    expires_in_secs: u64,
}

/// サービスの応答から見つけた承認の要求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplyChallenge {
    /// 応答の相関 ID（書き換えた応答に写す）。
    pub id: Option<u64>,
    pub request: HelperRequest,
}

/// サービスの応答の 1 行が、v2 の `approval_required` なら、その承認の要求を返す。
///
/// 応答には平文が載ることがあるので、`"approval_required"` の文字列を含む行だけを解釈する
/// （平文は base64 なので `"` を含まない）。
pub fn challenge_in_reply(line: &[u8]) -> Option<ReplyChallenge> {
    const NEEDLE: &[u8] = b"\"approval_required\"";
    if !line.windows(NEEDLE.len()).any(|w| w == NEEDLE) {
        return None;
    }
    let r: ReplyView = serde_json::from_slice(line).ok()?;
    if r.v != SERVICE_PROTOCOL_VERSION || r.ok {
        return None;
    }
    let e = r.error?;
    if e.code != ErrorCode::ApprovalRequired.as_str() {
        return None;
    }
    let a = e.approval?;
    Some(ReplyChallenge {
        id: r.id,
        request: HelperRequest {
            v: HELPER_VERSION,
            request: a.request,
            nonce: a.nonce,
            choices: a.choices,
            expires_in_secs: a.expires_in_secs,
        },
    })
}

/// ヘルパーの拒否の理由を [`DenyReason`] にする。知らない値は［拒否］として扱う。
pub fn deny_reason_of(reason: &str) -> DenyReason {
    [
        DenyReason::Rejected,
        DenyReason::Timeout,
        DenyReason::NoWindow,
        DenyReason::HelloCanceled,
        DenyReason::HelloFailed,
    ]
    .into_iter()
    .find(|r| r.as_str() == reason)
    .unwrap_or(DenyReason::Rejected)
}

fn clip(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_MESSAGE_CHARS)
        .collect()
}

/// ヘルパーの結果から、CLI に返す応答の 1 行（改行つき）を作る（ブリッジが使う）。
///
/// - 承認：`approval_required` の応答に、`error.approval.proof`（`nonce`・`choice`・`signature`）を
///   添える。CLI は `proof` を `approval` に入れて、同じ要求を送り直す
/// - 拒否：`denied`
/// - 失敗：ヘルパーの `code`（`hello_unavailable` 以外は `internal`）
pub fn reply_with_outcome(
    challenge: &ReplyChallenge,
    outcome: Result<HelperOutcome, String>,
) -> Zeroizing<Vec<u8>> {
    let v = SERVICE_PROTOCOL_VERSION;
    let id = challenge.id;
    let err = |code, m: String| Response::err(id, code, m).to_line_version(v);
    match outcome {
        Err(m) => err(
            ErrorCode::HelloUnavailable,
            format!("承認ヘルパーを使えません: {}", clip(&m)),
        ),
        Ok(HelperOutcome::Denied { reason }) => {
            let r = deny_reason_of(&reason);
            Response::denied(id, r, r.message()).to_line_version(v)
        }
        Ok(HelperOutcome::Failed { code, message }) => {
            let code = if code == ErrorCode::HelloUnavailable.as_str() {
                ErrorCode::HelloUnavailable
            } else {
                ErrorCode::Internal
            };
            err(code, format!("承認ヘルパー: {}", clip(&message)))
        }
        Ok(HelperOutcome::Approved { choice, signature }) => {
            let c = &challenge.request;
            let sig_ok = signature.len() <= MAX_SIGNATURE_LEN.div_ceil(3) * 4
                && B64.decode(&signature).is_ok_and(|s| !s.is_empty());
            if !c.choices.contains(&choice) {
                return err(
                    ErrorCode::Internal,
                    "承認ヘルパーが、提示していない許可の範囲を返しました".into(),
                );
            }
            if !sig_ok {
                return err(
                    ErrorCode::Internal,
                    "承認ヘルパーの署名の形が違います".into(),
                );
            }
            let body = serde_json::json!({
                "v": v,
                "id": id,
                "ok": false,
                "error": {
                    "code": ErrorCode::ApprovalRequired.as_str(),
                    "message": "承認ヘルパーで署名しました。error.approval.proof を approval に入れて、同じ要求を送り直してください",
                    "approval": {
                        "request": c.request,
                        "nonce": c.nonce,
                        "choices": c.choices,
                        "expires_in_secs": c.expires_in_secs,
                        "proof": {
                            "nonce": c.nonce,
                            "choice": choice,
                            "signature": signature,
                        },
                    },
                },
            });
            let mut line = Zeroizing::new(serde_json::to_vec(&body).unwrap_or_default());
            if line.is_empty() {
                return err(ErrorCode::Internal, "応答を作れません".into());
            }
            line.push(b'\n');
            line
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;
    use crate::approval::testing::key;
    use crate::approval::{ApprovalProof, Issue, PendingTable, Subject, choices_for, verify};

    const SID: &str = "S-1-5-21-1-2-3-1001";

    fn issue(
        timed: Option<Duration>,
        text: &ConfirmText,
    ) -> (PendingTable, crate::approval::ApprovalChallenge) {
        let mut t = PendingTable::default();
        let c = t
            .issue(
                Instant::now(),
                Issue {
                    user_sid: SID,
                    service_instance: "00",
                    subject: Subject::unlock(),
                    prompt: text,
                    choices: choices_for(timed),
                    lock_epoch: 1,
                    generation: None,
                },
            )
            .unwrap();
        (t, c)
    }

    fn timed_text() -> ConfirmText {
        ConfirmText {
            heading: "見出し".into(),
            body: "本文".into(),
            approve_label: "今回のみ承認".into(),
            timed_label: Some("5 分間承認".into()),
        }
    }

    /// サービスの応答の 1 行を、ブリッジに渡したときと同じ形で作る。
    fn service_reply(c: &crate::approval::ApprovalChallenge) -> Vec<u8> {
        Response::approval_required(Some(7), c.clone())
            .to_line_version(SERVICE_PROTOCOL_VERSION)
            .to_vec()
    }

    fn now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// サービスの応答 → ブリッジ → ヘルパー → ブリッジ → CLI の送り直し → サービスの検証、を通す。
    #[test]
    fn helper_signature_round_trip_is_accepted_by_the_service() {
        for (timed, want_timed) in [(false, false), (true, true)] {
            let text = timed_text();
            let (mut t, c) = issue(Some(Duration::from_secs(300)), &text);
            let found = challenge_in_reply(&service_reply(&c)).unwrap();
            assert_eq!(found.id, Some(7));
            // ブリッジ → ヘルパーの 1 行
            let line = found.request.to_line().unwrap();
            let req = HelperRequest::parse(&line).unwrap();
            let checked = check_request(&req, SID, now()).unwrap();
            assert_eq!(checked.text.heading, "見出し");
            assert_eq!(checked.text.timed_label.as_deref(), Some("5 分間承認"));
            let (choice, message) = checked.choice_and_message(timed).unwrap();
            let signature = B64.encode(key().sign(&message));
            let out = HelperReply::new(HelperOutcome::Approved {
                choice: choice.clone(),
                signature,
            })
            .to_line();
            let outcome = HelperReply::parse(&out).unwrap().outcome;
            // ブリッジ → CLI
            let reply = reply_with_outcome(&found, Ok(outcome));
            let v: serde_json::Value = serde_json::from_slice(&reply).unwrap();
            assert_eq!(v["v"], 2);
            assert_eq!(v["id"], 7);
            assert_eq!(v["error"]["code"], "approval_required");
            let p = &v["error"]["approval"]["proof"];
            let proof = ApprovalProof {
                nonce: p["nonce"].as_str().unwrap().to_string(),
                choice: p["choice"].as_str().unwrap().to_string(),
                signature: B64.decode(p["signature"].as_str().unwrap()).unwrap(),
            };
            // CLI の送り直し → サービス
            let pending = t.take(&proof.nonce, Instant::now()).unwrap();
            assert_eq!(
                verify(
                    &pending,
                    &key().public(),
                    &proof,
                    &Subject::unlock(),
                    1,
                    None
                ),
                Ok(want_timed)
            );
        }
    }

    /// ブラウザ拡張の解錠の要求（ADR 0014 の 6）も、ヘルパーは形の名前を見て、拡張の区切りで署名させる。
    #[test]
    fn helper_signs_extension_unlock_with_its_own_domain() {
        let vaults = vec![crate::protocol::ExtensionVaultRef {
            vault_id: "web".into(),
            generation: 1,
            key_epoch: 1,
        }];
        let peer = serk_core::local_transfer::ServerAccount::from_origin(
            "https://example.com",
            "AQEBAQEBAQEBAQEBAQEBAQ",
        )
        .unwrap();
        let subject = Subject::extension_unlock(&[7u8; 32], "n", &vaults, &peer, false);
        let text = ConfirmText::extension_unlock(
            &["web".to_string()],
            &peer,
            false,
            "0000 0000 0000 0000",
        );
        let mut t = PendingTable::default();
        let c = t
            .issue(
                Instant::now(),
                Issue {
                    user_sid: SID,
                    service_instance: "00",
                    subject: subject.clone(),
                    prompt: &text,
                    choices: choices_for(None),
                    lock_epoch: 1,
                    generation: Some(3),
                },
            )
            .unwrap();
        let found = challenge_in_reply(&service_reply(&c)).unwrap();
        let req = HelperRequest::parse(&found.request.to_line().unwrap()).unwrap();
        let checked = check_request(&req, SID, now()).unwrap();
        assert_eq!(checked.format, crate::approval::EXTENSION_REQUEST_FORMAT);
        assert_eq!(checked.text.heading, "ブラウザ拡張を解錠しますか");
        let (choice, message) = checked.choice_and_message(false).unwrap();
        assert!(message.starts_with(crate::approval::EXTENSION_SIGNATURE_DOMAIN));
        let proof = ApprovalProof {
            nonce: c.nonce.clone(),
            choice,
            signature: key().sign(&message),
        };
        let pending = t.take(&proof.nonce, Instant::now()).unwrap();
        assert_eq!(
            verify(&pending, &key().public(), &proof, &subject, 1, Some(3)),
            Ok(false)
        );
    }

    #[test]
    fn helper_refuses_requests_it_must_not_sign() {
        let text = timed_text();
        let (_t, c) = issue(Some(Duration::from_secs(300)), &text);
        let base = challenge_in_reply(&service_reply(&c)).unwrap().request;
        let check = |edit: &dyn Fn(&mut HelperRequest), sid: &str, now: u64| {
            let mut r = base.clone();
            edit(&mut r);
            check_request(&r, sid, now)
        };
        assert!(check(&|_| {}, SID, now()).is_ok());
        // ほかの利用者あて
        assert!(check(&|_| {}, "S-1-5-21-1-2-3-1002", now()).is_err());
        // 期限切れ
        assert!(check(&|_| {}, SID, now() + 121).is_err());
        // 外のノンス・選択肢を、正規化した要求と違う値にする
        assert!(check(&|r| r.nonce = "0".repeat(32), SID, now()).is_err());
        assert!(
            check(
                &|r| r.choices = vec!["once".into(), "grant:3600".into()],
                SID,
                now()
            )
            .is_err()
        );
        // 正規化した要求の形の名前が違う
        assert!(
            check(
                &|r| r.request = r
                    .request
                    .replace(REQUEST_FORMAT, "serk-approval-request/v9"),
                SID,
                now()
            )
            .is_err()
        );
        // 同じキーが 2 回ある（画面に出す値と、別の読み方の値を食い違わせる）
        assert!(
            check(
                &|r| r.request = r.request.replacen('{', r#"{"user_sid":"S-1-5-21-9","#, 1),
                SID,
                now()
            )
            .is_err()
        );
        // 大きすぎる
        assert!(
            check(
                &|r| r.request.push_str(&" ".repeat(MAX_REQUEST_LEN)),
                SID,
                now()
            )
            .is_err()
        );
    }

    #[test]
    fn choices_are_checked_strictly() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        assert_eq!(timed_choice_of(&v(&["once"])), Ok(None));
        assert_eq!(
            timed_choice_of(&v(&["once", "grant:300"])),
            Ok(Some("grant:300".into()))
        );
        for bad in [
            v(&[]),
            v(&["grant:300"]),
            v(&["once", "grant:0"]),
            v(&["once", "grant:"]),
            v(&["once", "grant:+5"]),
            v(&["once", "grant:05"]),
            v(&["once", "always"]),
            v(&["once", "grant:300", "grant:600"]),
        ] {
            assert!(timed_choice_of(&bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn timed_button_is_offered_only_with_a_timed_choice() {
        // 高機密の Vault：once だけ。文面に時間付きのボタンがあっても出さない
        let text = timed_text();
        let (_t, c) = issue(None, &text);
        let r = challenge_in_reply(&service_reply(&c)).unwrap().request;
        let checked = check_request(&r, SID, now()).unwrap();
        assert_eq!(checked.text.timed_label, None);
        assert_eq!(checked.timed_choice, None);
        assert!(checked.choice_and_message(true).is_none());
        assert_eq!(checked.choice_and_message(false).unwrap().0, "once");
        // 時間付きの選択肢があっても、ボタンの文が無ければ選ばせない
        let (_t, c) = issue(Some(Duration::from_secs(300)), &ConfirmText::unlock());
        let r = challenge_in_reply(&service_reply(&c)).unwrap().request;
        let checked = check_request(&r, SID, now()).unwrap();
        assert_eq!(checked.timed_choice, None);
        assert!(checked.choice_and_message(true).is_none());
    }

    #[test]
    fn bridge_handles_only_v2_approval_required() {
        let text = timed_text();
        let (_t, c) = issue(None, &text);
        let line = service_reply(&c);
        assert!(challenge_in_reply(&line).is_some());
        // v1 の応答は扱わない（user モードのエージェントは承認の要求を返さない）
        let v1 = Response::approval_required(Some(7), c.clone()).to_line_version(1);
        assert!(challenge_in_reply(&v1).is_none());
        // ほかのエラーと成功
        let other =
            Response::err(Some(1), ErrorCode::Locked, "approval_required").to_line_version(2);
        assert!(challenge_in_reply(&other).is_none());
        let ok = Response::ok(Some(1), serde_json::json!({"note":"approval_required"}))
            .to_line_version(2);
        assert!(challenge_in_reply(&ok).is_none());
        assert!(challenge_in_reply(b"not json \"approval_required\"").is_none());
    }

    #[test]
    fn bridge_rewrites_denials_failures_and_bad_choices() {
        let text = timed_text();
        let (_t, c) = issue(None, &text);
        let found = challenge_in_reply(&service_reply(&c)).unwrap();
        let code = |o: Result<HelperOutcome, String>| {
            let line = reply_with_outcome(&found, o);
            let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(v["v"], 2);
            assert_eq!(v["id"], 7);
            assert!(v["error"]["approval"].is_null(), "{v}");
            v["error"]["code"].as_str().unwrap().to_string()
        };
        assert_eq!(
            code(Ok(HelperOutcome::Denied {
                reason: "rejected".into()
            })),
            "denied"
        );
        // 拒否の理由は、サービスと同じ reason に写す（知らない値は rejected）
        for (given, want) in [
            ("timeout", "timeout"),
            ("hello_canceled", "hello_canceled"),
            ("whatever", "rejected"),
        ] {
            let line = reply_with_outcome(
                &found,
                Ok(HelperOutcome::Denied {
                    reason: given.into(),
                }),
            );
            let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
            assert_eq!(v["error"]["code"], "denied");
            assert_eq!(v["error"]["reason"], want);
        }
        assert_eq!(
            code(Ok(HelperOutcome::Failed {
                code: "hello_unavailable".into(),
                message: "鍵がありません".into()
            })),
            "hello_unavailable"
        );
        // ヘルパーが not_enrolled などを返しても写さない（CLI のモードの切り替えに使われるため）
        assert_eq!(
            code(Ok(HelperOutcome::Failed {
                code: "not_enrolled".into(),
                message: "x".into()
            })),
            "internal"
        );
        assert_eq!(code(Err("起動できません".into())), "hello_unavailable");
        // 提示していない choice・形の違う署名は、送り直させない
        assert_eq!(
            code(Ok(HelperOutcome::Approved {
                choice: "grant:300".into(),
                signature: B64.encode([1u8; 256]),
            })),
            "internal"
        );
        assert_eq!(
            code(Ok(HelperOutcome::Approved {
                choice: "once".into(),
                signature: "***".into(),
            })),
            "internal"
        );
    }

    #[test]
    fn approver_runs_only_for_the_service_and_waits_a_bounded_time() {
        assert!(PipeOwner::Service.may_run_approver());
        assert!(!PipeOwner::CurrentUser.may_run_approver());
        let g = Duration::from_secs(30);
        assert_eq!(approver_wait_limit(120, g), Duration::from_secs(150));
        assert_eq!(approver_wait_limit(5, g), Duration::from_secs(35));
        // 極端な値でもあふれず、期限の上限で切り詰める
        assert_eq!(approver_wait_limit(u64::MAX, g), Duration::from_secs(150));
    }

    #[test]
    fn helper_lines_have_a_version() {
        let r = HelperReply::new(HelperOutcome::Denied {
            reason: "timeout".into(),
        });
        let line = r.to_line();
        assert!(line.ends_with(b"\n"));
        assert_eq!(HelperReply::parse(&line).unwrap(), r);
        assert!(HelperReply::parse(br#"{"v":2,"result":"denied","reason":"x"}"#).is_err());
        assert!(
            HelperRequest::parse(
                br#"{"v":2,"request":"{}","nonce":"","choices":[],"expires_in_secs":1}"#
            )
            .is_err()
        );
    }
}
