//! ブラウザ拡張のネイティブメッセージングのホスト（`serk-native-host.exe`）の、OS に依存しない層
//! （ADR 0014 の 6）。
//!
//! ```text
//! 拡張 ─chrome.runtime.connectNative─▶ serk-native-host.exe（利用者）─Named Pipe─▶ serk-agent サービス
//!                                         └─起動─▶ serk-approver.exe（利用者）─▶ Windows Hello で署名
//! ```
//!
//! - ホストは中継にとどめ、鍵の判断はサービスがする。拡張から受け付けるのは [`ExtensionRequest`] の
//!   決まった種類（状態・解錠・ロック・確認値の引き継ぎ・ペアリング）だけで、ほかのコマンド
//!   （`decrypt` やペアリングの開始 `local_pair_begin` など）はサービスに送らない
//! - 拡張とのあいだは、ネイティブメッセージングの枠（4 バイトのリトルエンディアンの長さ + UTF-8 の
//!   JSON。[`encode_message`]・[`decode_length`]）
//! - 解錠では、サービスが返した承認の要求を承認ヘルパーに渡し、署名を付けて送り直す
//!   （[`resend_with_proof`]）。サービスの応答には、包んだ鍵しか載らない
//! - ホストは状態（`extension_status`）を定期的に照会し、変わったら拡張に知らせる（[`StatusTracker`]）。
//!   拡張は、ロックした・ロックや解錠の世代が変わった・ポリシーの版が変わった、のどれでもロックする
//!   （確かめずにロックする。ロックは安全側の操作のため）
//! - 拡張が送る `id` は、応答に写す相関 ID で、サービスへの要求の `id` とは別

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::protocol::{
    EXTENSION_NONCE_HEX_LEN, EXTENSION_UPDATE_REQUIRED, ExtensionVaultRef, SERVICE_PROTOCOL_VERSION,
};

/// ホストの名前（拡張の `chrome.runtime.connectNative` に渡す名前と、レジストリのキーの名前）。
pub const HOST_NAME: &str = "serk.agent";
/// ホストの実行ファイルの名前。`%ProgramFiles%\serk` に置く。
pub const HOST_EXE: &str = "serk-native-host.exe";
/// ホストのマニフェスト（JSON）のファイルの名前。`%ProgramFiles%\serk` に置き、MSI が `HKLM` に登録する。
pub const HOST_MANIFEST: &str = "serk-native-host.json";
/// serk の拡張の ID（`extension/wxt.config.ts` の `key` の公開鍵から決まる）。マニフェストの
/// `allowed_origins` に書く唯一の拡張。
pub const EXTENSION_ID: &str = "hnfmbjiopnedcjldcldgicgjefldoilo";
/// 拡張から受け付ける 1 つのメッセージの上限（バイト）。鍵を求める要求は数 KiB に収まる。
pub const MAX_INCOMING: u32 = 64 * 1024;
/// 拡張へ送る 1 つのメッセージの上限（Chrome の上限は 1 MiB）。
pub const MAX_OUTGOING: usize = 1024 * 1024;
/// 状態を照会する間隔（秒）。
pub const POLL_SECS: u64 = 1;

/// メッセージの長さ（4 バイトのリトルエンディアン）を読む。上限を超えれば `Err`。
pub fn decode_length(prefix: [u8; 4]) -> Result<usize, String> {
    let n = u32::from_le_bytes(prefix);
    if n == 0 || n > MAX_INCOMING {
        return Err(format!(
            "拡張機能からのメッセージの長さが 1〜{MAX_INCOMING} バイトではありません"
        ));
    }
    Ok(n as usize)
}

/// 拡張へ送るメッセージを、長さを付けた枠にする。上限を超えれば `Err`。
pub fn encode_message(v: &Value) -> Result<Vec<u8>, String> {
    let body = serde_json::to_vec(v).map_err(|e| format!("メッセージを作れません: {e}"))?;
    if body.len() > MAX_OUTGOING {
        return Err("拡張機能へのメッセージが上限を超えました".into());
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// 拡張からの要求。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtensionRequest {
    /// いまの状態を返す。
    Status,
    /// 鍵を求める（`extension_unlock`）。
    Unlock {
        recipient: String,
        request_nonce: String,
        vaults: Vec<ExtensionVaultRef>,
        /// 形 2（ADR 0014 の 9-2）で求める Vault の ID 一覧。承認の署名の対象（`vaults`）には入れない。
        v2_vault_ids: Vec<String>,
        /// 鍵を使うサーバの origin とアカウント ID（拡張のログイン中のアカウント。#368）。
        origin: String,
        account_id: String,
    },
    /// 確認値の登録の要求を始める（ADR 0020 の `checkpoint_begin`）。
    CheckpointBegin {
        origin: String,
        account_id: String,
        account_key_id: String,
    },
    /// WebUI の確認値の受取要求（Vault Key の預託には使えない）。
    CheckpointOffer { origin: String, request_id: String },
    CheckpointFinish {
        origin: String,
        reply: serk_core::local_transfer::Reply,
    },
    /// ペアリングの C をサービスへ送る（#277）。
    PairCommit {
        origin: String,
        request_id: String,
        commitment: String,
    },
    /// ペアリングの A と rA をサービスへ送る（#277）。
    PairReveal {
        origin: String,
        request_id: String,
        browser_public: String,
        browser_random: String,
    },
    /// ペアリングの要求を取り消す（#277）。
    PairCancel { origin: String, request_id: String },
    /// 常駐エージェントをロックする（拡張の利用者がロックしたとき）。
    Lock,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawRequest {
    id: u64,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    recipient: Option<String>,
    #[serde(default)]
    request_nonce: Option<String>,
    #[serde(default)]
    vaults: Option<Vec<ExtensionVaultRef>>,
    #[serde(default)]
    v2_vault_ids: Option<Vec<String>>,
    #[serde(default)]
    origin: Option<String>,
    #[serde(default)]
    account_id: Option<String>,
    #[serde(default)]
    account_key_id: Option<String>,
    #[serde(default)]
    checkpoint_request_id: Option<String>,
    #[serde(default)]
    checkpoint_reply: Option<serk_core::local_transfer::Reply>,
    #[serde(default)]
    checkpoint_origin: Option<String>,
    #[serde(default)]
    checkpoint_account_id: Option<String>,
    #[serde(default)]
    pair_origin: Option<String>,
    #[serde(default)]
    pair_request_id: Option<String>,
    #[serde(default)]
    pair_commitment: Option<String>,
    #[serde(default)]
    pair_public: Option<String>,
    #[serde(default)]
    pair_random: Option<String>,
}

/// 拡張からのメッセージを解釈する。`id` と要求を返す。知らない種類・余計なフィールドは断る。
pub fn parse_request(body: &[u8]) -> Result<(u64, ExtensionRequest), String> {
    let r: RawRequest =
        serde_json::from_slice(body).map_err(|_| "拡張機能からのメッセージを解釈できません")?;
    let unlock_fields = r.recipient.is_some()
        || r.request_nonce.is_some()
        || r.vaults.is_some()
        || r.v2_vault_ids.is_some()
        || r.origin.is_some()
        || r.account_id.is_some();
    let checkpoint_fields = r.checkpoint_request_id.is_some()
        || r.checkpoint_reply.is_some()
        || r.checkpoint_origin.is_some()
        || r.checkpoint_account_id.is_some()
        || r.account_key_id.is_some();
    let pair_fields = r.pair_origin.is_some()
        || r.pair_request_id.is_some()
        || r.pair_commitment.is_some()
        || r.pair_public.is_some()
        || r.pair_random.is_some();
    let req = match r.kind.as_str() {
        "status" if !unlock_fields && !checkpoint_fields && !pair_fields => {
            ExtensionRequest::Status
        }
        "lock" if !unlock_fields && !checkpoint_fields && !pair_fields => ExtensionRequest::Lock,
        "checkpoint_begin"
            if !unlock_fields
                && !pair_fields
                && r.checkpoint_request_id.is_none()
                && r.checkpoint_reply.is_none() =>
        {
            ExtensionRequest::CheckpointBegin {
                origin: r
                    .checkpoint_origin
                    .ok_or("チェックポイントの送信元がありません")?,
                account_id: r
                    .checkpoint_account_id
                    .ok_or("チェックポイントのアカウント ID がありません")?,
                account_key_id: r.account_key_id.ok_or("アカウントの鍵の ID がありません")?,
            }
        }
        "checkpoint_offer"
            if !unlock_fields
                && !pair_fields
                && r.checkpoint_reply.is_none()
                && r.checkpoint_account_id.is_none()
                && r.account_key_id.is_none() =>
        {
            ExtensionRequest::CheckpointOffer {
                origin: r
                    .checkpoint_origin
                    .ok_or("チェックポイントの送信元がありません")?,
                request_id: r
                    .checkpoint_request_id
                    .ok_or("チェックポイントの要求 ID がありません")?,
            }
        }
        "checkpoint_finish"
            if !unlock_fields
                && !pair_fields
                && r.checkpoint_request_id.is_none()
                && r.checkpoint_account_id.is_none()
                && r.account_key_id.is_none() =>
        {
            ExtensionRequest::CheckpointFinish {
                origin: r
                    .checkpoint_origin
                    .ok_or("チェックポイントの送信元がありません")?,
                reply: r
                    .checkpoint_reply
                    .ok_or("チェックポイントの応答がありません")?,
            }
        }
        "pair_commit"
            if !unlock_fields
                && !checkpoint_fields
                && r.pair_public.is_none()
                && r.pair_random.is_none() =>
        {
            ExtensionRequest::PairCommit {
                origin: r.pair_origin.ok_or("ペアリングの送信元がありません")?,
                request_id: r
                    .pair_request_id
                    .ok_or("ペアリングの要求 ID がありません")?,
                commitment: r
                    .pair_commitment
                    .ok_or("ペアリングの約束の値がありません")?,
            }
        }
        "pair_reveal" if !unlock_fields && !checkpoint_fields && r.pair_commitment.is_none() => {
            ExtensionRequest::PairReveal {
                origin: r.pair_origin.ok_or("ペアリングの送信元がありません")?,
                request_id: r
                    .pair_request_id
                    .ok_or("ペアリングの要求 ID がありません")?,
                browser_public: r.pair_public.ok_or("ペアリングの公開鍵がありません")?,
                browser_random: r.pair_random.ok_or("ペアリングの乱数がありません")?,
            }
        }
        "pair_cancel"
            if !unlock_fields
                && !checkpoint_fields
                && r.pair_commitment.is_none()
                && r.pair_public.is_none()
                && r.pair_random.is_none() =>
        {
            ExtensionRequest::PairCancel {
                origin: r.pair_origin.ok_or("ペアリングの送信元がありません")?,
                request_id: r
                    .pair_request_id
                    .ok_or("ペアリングの要求 ID がありません")?,
            }
        }
        "unlock" if !checkpoint_fields && !pair_fields => ExtensionRequest::Unlock {
            recipient: r.recipient.ok_or("recipient がありません")?,
            request_nonce: r
                .request_nonce
                .filter(|n| n.len() == EXTENSION_NONCE_HEX_LEN)
                .ok_or("request_nonce の形が違います")?,
            vaults: r.vaults.ok_or("vaults がありません")?,
            v2_vault_ids: r.v2_vault_ids.unwrap_or_default(),
            origin: r.origin.ok_or(EXTENSION_UPDATE_REQUIRED)?,
            account_id: r.account_id.ok_or(EXTENSION_UPDATE_REQUIRED)?,
        },
        _ => return Err("知らない種類の要求です".into()),
    };
    Ok((r.id, req))
}

/// 解釈できなかったメッセージの `id`（応答を拡張の要求に対応づけるため）。読めなければ 0。
pub fn request_id(body: &[u8]) -> u64 {
    serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v.get("id")?.as_u64())
        .unwrap_or(0)
}

/// サービスに送る 1 行（改行を含まない）。値の検査はサービスがする。
pub fn agent_line(req: &ExtensionRequest, id: u64) -> Vec<u8> {
    let v = SERVICE_PROTOCOL_VERSION;
    let body = match req {
        ExtensionRequest::Status => json!({"v": v, "id": id, "cmd": "extension_status"}),
        ExtensionRequest::Lock => json!({"v": v, "id": id, "cmd": "lock"}),
        ExtensionRequest::CheckpointBegin {
            origin,
            account_id,
            account_key_id,
        } => json!({
            "v": v, "id": id, "cmd": "checkpoint_begin",
            "transfer_origin": origin, "transfer_account_id": account_id, "account_key_id": account_key_id,
        }),
        ExtensionRequest::CheckpointOffer { origin, request_id } => json!({
            "v": v, "id": id, "cmd": "local_checkpoint_offer", "transfer_origin": origin, "request_nonce": request_id,
        }),
        ExtensionRequest::CheckpointFinish { origin, reply } => json!({
            "v": v, "id": id, "cmd": "local_checkpoint_finish", "transfer_origin": origin, "transfer_reply": reply,
        }),
        ExtensionRequest::PairCommit {
            origin,
            request_id,
            commitment,
        } => json!({
            "v": v, "id": id, "cmd": "pair_commit",
            "transfer_origin": origin, "pair_request_id": request_id, "pair_commitment": commitment,
        }),
        ExtensionRequest::PairReveal {
            origin,
            request_id,
            browser_public,
            browser_random,
        } => json!({
            "v": v, "id": id, "cmd": "pair_reveal",
            "transfer_origin": origin, "pair_request_id": request_id,
            "pair_public": browser_public, "pair_random": browser_random,
        }),
        ExtensionRequest::PairCancel { origin, request_id } => json!({
            "v": v, "id": id, "cmd": "pair_cancel",
            "transfer_origin": origin, "pair_request_id": request_id,
        }),
        ExtensionRequest::Unlock {
            recipient,
            request_nonce,
            vaults,
            v2_vault_ids,
            origin,
            account_id,
        } => {
            let mut line = json!({
                "v": v,
                "id": id,
                "cmd": "extension_unlock",
                "recipient": recipient,
                "request_nonce": request_nonce,
                "vaults": vaults,
                "transfer_origin": origin,
                "transfer_account_id": account_id,
            });
            // 形 2 で求める Vault が無いときは付けない。
            if !v2_vault_ids.is_empty() {
                line["v2_vault_ids"] = json!(v2_vault_ids);
            }
            line
        }
    };
    body.to_string().into_bytes()
}

/// 承認ヘルパーの結果が拒否・失敗・時間切れだったときに、サービスへ送る `pair_cancel` の行（#277）。
///
/// 承認を待っていたのがペアリングの明かし（`pair_reveal`）で、まだ署名を送り直していないときだけ作る。
/// 承認された（`approved`）ときと、ほかの要求（解錠・確認値）では `None`。
pub fn pair_cancel_after_approval(
    request: &ExtensionRequest,
    id: u64,
    approved: bool,
) -> Option<Vec<u8>> {
    let ExtensionRequest::PairReveal {
        origin, request_id, ..
    } = request
    else {
        return None;
    };
    if approved {
        return None;
    }
    Some(agent_line(
        &ExtensionRequest::PairCancel {
            origin: origin.clone(),
            request_id: request_id.clone(),
        },
        id,
    ))
}

/// ブリッジと同じく承認ヘルパーの署名を添えた `approval_required` の応答（[`crate::approver::reply_with_outcome`]）
/// から、同じ要求に `approval` を付けた送り直しの行を作る。署名が無い応答（拒否・失敗）なら `None`。
pub fn resend_with_proof(request: &[u8], reply: &[u8]) -> Option<Vec<u8>> {
    let r: Value = serde_json::from_slice(reply).ok()?;
    let proof = r.get("error")?.get("approval")?.get("proof")?;
    let approval = json!({
        "nonce": proof.get("nonce")?.as_str()?,
        "choice": proof.get("choice")?.as_str()?,
        "signature": proof.get("signature")?.as_str()?,
    });
    let mut req: Value = serde_json::from_slice(request).ok()?;
    req.as_object_mut()?.insert("approval".into(), approval);
    Some(req.to_string().into_bytes())
}

/// サービスの応答を、拡張への応答にする。`result` か `error`（`code`・`message`・`reason`）だけを写す。
pub fn to_extension(id: u64, reply: &[u8]) -> Value {
    let Ok(r) = serde_json::from_slice::<Value>(reply) else {
        return error_message(id, "internal", "Windows サービスの応答を解釈できません");
    };
    if r.get("ok").and_then(Value::as_bool) == Some(true) {
        return json!({"type": "result", "id": id, "ok": true, "result": r.get("result").cloned().unwrap_or(Value::Null)});
    }
    let e = r.get("error").cloned().unwrap_or(Value::Null);
    let pick = |k: &str| e.get(k).and_then(Value::as_str).map(str::to_string);
    json!({
        "type": "result",
        "id": id,
        "ok": false,
        "error": {
            "code": pick("code").unwrap_or_else(|| "internal".into()),
            "message": pick("message").unwrap_or_default(),
            "reason": pick("reason"),
        },
    })
}

/// ホスト自身のエラーを、拡張への応答にする。
pub fn error_message(id: u64, code: &str, message: &str) -> Value {
    json!({"type": "result", "id": id, "ok": false, "error": {"code": code, "message": message, "reason": null}})
}

/// 拡張に出す Vault と、その相手。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub struct ExtensionPermission {
    pub vault_id: String,
    pub origin: String,
    pub account_id: String,
}

/// 拡張に知らせる状態（`extension_status` の結果のうち、拡張がロックを判断する値）。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct AgentStatus {
    pub locked: bool,
    pub lock_epoch: u64,
    pub unlock_generation: Option<u64>,
    /// 解錠セッションの番号。古いサービスは省く。
    #[serde(default)]
    pub unlock_session: Option<String>,
    pub policy_version: u64,
    /// 拡張に出す Vault と相手の組。省かれたら省いたまま伝え、拡張が止める（ADR 0014 の 9-3、#368）。
    #[serde(default)]
    pub extension_permissions: Option<Vec<ExtensionPermission>>,
    /// 常駐サービスが対応している受け渡しの形（`2` / `3`）。古いサービスが省いたときは空。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transfer_formats: Vec<u32>,
    /// 解錠してからロックするまでの時間（秒）。古いサービスは省く。
    #[serde(default)]
    pub unlock_timeout_secs: Option<u64>,
}

impl AgentStatus {
    /// `extension_status` の応答の 1 行から読む。
    pub fn from_reply(reply: &[u8]) -> Option<Self> {
        let r: Value = serde_json::from_slice(reply).ok()?;
        if r.get("ok").and_then(Value::as_bool) != Some(true) {
            return None;
        }
        serde_json::from_value(r.get("result")?.clone()).ok()
    }

    /// 拡張への知らせ。
    pub fn event(&self) -> Value {
        let mut event = json!({
            "type": "status",
            "locked": self.locked,
            "lock_epoch": self.lock_epoch,
            "unlock_generation": self.unlock_generation,
            "policy_version": self.policy_version,
        });
        if let Some(permissions) = &self.extension_permissions {
            event["extension_permissions"] = json!(permissions);
        }
        // 対応している受け渡しの形は、あるときだけ伝える（古いサービスとの組み合わせで拡張が判断する）
        if !self.transfer_formats.is_empty() {
            event["transfer_formats"] = json!(self.transfer_formats);
        }
        if let Some(session) = &self.unlock_session {
            event["unlock_session"] = json!(session);
        }
        if let Some(secs) = self.unlock_timeout_secs {
            event["unlock_timeout_secs"] = json!(secs);
        }
        event
    }
}

/// 照会した状態が前と変わったかを見る。
#[derive(Debug, Default)]
pub struct StatusTracker {
    last: Option<AgentStatus>,
}

impl StatusTracker {
    /// `status` が前に知らせたものと違えば（初めてのときを含む）、知らせる内容を返す。
    pub fn observe(&mut self, status: AgentStatus) -> Option<Value> {
        if self.last.as_ref() == Some(&status) {
            return None;
        }
        let ev = status.event();
        self.last = Some(status);
        Some(ev)
    }
}

/// 拡張の origin（Chrome がホストを起動するときに最初の引数で渡す）か。`allowed` は登録した拡張の ID。
///
/// 同じユーザーのプロセスは同じ引数でホストを起動できるので、守りではない（ADR 0014 の 6）。
/// マニフェストの `allowed_origins` と食い違う起動を、早めに断るためだけに見る。
pub fn origin_allowed(arg: &str, allowed: &str) -> bool {
    arg.strip_prefix("chrome-extension://")
        .and_then(|r| r.strip_suffix('/'))
        .is_some_and(|id| id == allowed)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frames_are_little_endian_and_bounded() {
        let out = encode_message(&json!({"a": 1})).unwrap();
        assert_eq!(&out[..4], &7u32.to_le_bytes());
        assert_eq!(&out[4..], br#"{"a":1}"#);
        assert_eq!(decode_length(7u32.to_le_bytes()), Ok(7));
        assert!(decode_length(0u32.to_le_bytes()).is_err());
        assert!(decode_length((MAX_INCOMING + 1).to_le_bytes()).is_err());
        assert_eq!(
            decode_length(MAX_INCOMING.to_le_bytes()),
            Ok(MAX_INCOMING as usize)
        );
        let big = json!("x".repeat(MAX_OUTGOING));
        assert!(encode_message(&big).is_err());
    }

    #[test]
    fn checkpoint_begin_is_forwarded_and_field_isolation_is_kept() {
        let (id, req) = parse_request(
            br#"{"id":7,"type":"checkpoint_begin","checkpoint_origin":"https://example.com","checkpoint_account_id":"AQEBAQEBAQEBAQEBAQEBAQ","account_key_id":"00112233445566778899aabbccddeeff"}"#,
        )
        .unwrap();
        assert_eq!(id, 7);
        assert_eq!(
            req,
            ExtensionRequest::CheckpointBegin {
                origin: "https://example.com".into(),
                account_id: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
                account_key_id: "00112233445566778899aabbccddeeff".into(),
            }
        );
        let line = agent_line(&req, 7);
        let v: serde_json::Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["cmd"], "checkpoint_begin");
        assert_eq!(v["transfer_origin"], "https://example.com");
        assert_eq!(v["transfer_account_id"], "AQEBAQEBAQEBAQEBAQEBAQ");
        assert_eq!(v["account_key_id"], "00112233445566778899aabbccddeeff");
        for bad in [
            br#"{"id":7,"type":"checkpoint_begin","checkpoint_origin":"https://example.com","checkpoint_account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#.as_slice(),
            br#"{"id":7,"type":"checkpoint_begin","checkpoint_origin":"https://example.com","account_key_id":"00112233445566778899aabbccddeeff"}"#,
            br#"{"id":7,"type":"checkpoint_begin","checkpoint_origin":"https://example.com","checkpoint_account_id":"AQEBAQEBAQEBAQEBAQEBAQ","account_key_id":"00112233445566778899aabbccddeeff","checkpoint_reply":{}}"#,
            br#"{"id":7,"type":"checkpoint_offer","checkpoint_origin":"https://example.com","checkpoint_request_id":"AAAAAAAAAAAAAAAAAAAAAA","account_key_id":"00112233445566778899aabbccddeeff"}"#,
            br#"{"id":7,"type":"status","account_key_id":"00112233445566778899aabbccddeeff"}"#,
        ] {
            assert!(parse_request(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn only_the_allowed_requests_are_accepted() {
        assert_eq!(
            parse_request(br#"{"id":1,"type":"status"}"#),
            Ok((1, ExtensionRequest::Status))
        );
        assert_eq!(
            parse_request(br#"{"id":2,"type":"lock"}"#),
            Ok((2, ExtensionRequest::Lock))
        );
        let (id, req) = parse_request(
            br#"{"id":3,"type":"unlock","recipient":"AA==","request_nonce":"00112233445566778899aabbccddeeff","vaults":[{"vault_id":"w","generation":1,"key_epoch":1}],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#,
        )
        .unwrap();
        assert_eq!(id, 3);
        assert!(matches!(req, ExtensionRequest::Unlock { .. }));
        let value = "A".repeat(43);
        for (line, want) in [
            (
                format!(
                    r#"{{"id":4,"type":"pair_commit","pair_origin":"https://example.com","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA","pair_commitment":"{value}"}}"#
                ),
                "pair_commit",
            ),
            (
                format!(
                    r#"{{"id":5,"type":"pair_reveal","pair_origin":"https://example.com","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA","pair_public":"{value}","pair_random":"{value}"}}"#
                ),
                "pair_reveal",
            ),
            (
                r#"{"id":6,"type":"pair_cancel","pair_origin":"https://example.com","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#.to_string(),
                "pair_cancel",
            ),
        ] {
            let (id, req) = parse_request(line.as_bytes()).unwrap();
            let (expected_id, kind) = match req {
                ExtensionRequest::PairCommit { .. } => (4, "pair_commit"),
                ExtensionRequest::PairReveal { .. } => (5, "pair_reveal"),
                ExtensionRequest::PairCancel { .. } => (6, "pair_cancel"),
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!((id, kind), (expected_id, want));
        }
        for bad in [
            br#"{"id":1,"type":"decrypt"}"#.as_slice(),
            br#"{"id":1,"type":"status","cmd":"decrypt"}"#,
            br#"{"id":1,"type":"status","vaults":[]}"#,
            br#"{"type":"status"}"#,
            br#"{"id":1,"type":"unlock","recipient":"AA==","request_nonce":"00","vaults":[],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#,
            br#"{"id":1,"type":"unlock","request_nonce":"00112233445566778899aabbccddeeff","vaults":[],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#,
            // ペアリングのフィールドを、ほかの要求や別のペアリングの要求に混ぜる
            br#"{"id":1,"type":"status","pair_origin":"https://example.com"}"#,
            br#"{"id":1,"type":"unlock","recipient":"AA==","request_nonce":"00112233445566778899aabbccddeeff","vaults":[],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            br#"{"id":1,"type":"checkpoint_offer","checkpoint_origin":"https://example.com","checkpoint_request_id":"AAAAAAAAAAAAAAAAAAAAAA","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            br#"{"id":1,"type":"pair_commit","pair_origin":"https://example.com","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            br#"{"id":1,"type":"pair_cancel","pair_origin":"https://example.com","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA","pair_commitment":"x"}"#,
            b"not json",
            // サービスだけが使うコマンドは、拡張から送れない
            br#"{"id":1,"type":"local_pair_begin","transfer_origin":"https://example.com"}"#,
            br#"{"id":1,"type":"local_pair_status","pair_request_id":"AAAAAAAAAAAAAAAAAAAAAA"}"#,
            br#"{"id":1,"type":"local_pair","transfer_origin":"https://example.com"}"#,
        ] {
            assert!(parse_request(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    /// 相手（origin とアカウント ID）は `unlock` に必須で、ほかの種類の要求には付けられない（#368）。
    #[test]
    fn the_peer_is_required_for_unlock_and_refused_elsewhere() {
        let peer = [
            ("origin", "https://example.com"),
            ("account_id", "AQEBAQEBAQEBAQEBAQEBAQ"),
        ];
        let id = "AAAAAAAAAAAAAAAAAAAAAA";
        let value = "A".repeat(43);
        let unlock = json!({
            "id": 1, "type": "unlock", "recipient": "AA==",
            "request_nonce": "00112233445566778899aabbccddeeff", "vaults": [],
            "origin": peer[0].1, "account_id": peer[1].1,
        });
        assert!(parse_request(unlock.to_string().as_bytes()).is_ok());
        for (field, _) in peer {
            let mut line = unlock.clone();
            line.as_object_mut().unwrap().remove(field);
            assert_eq!(
                parse_request(line.to_string().as_bytes()),
                Err(EXTENSION_UPDATE_REQUIRED.into())
            );
        }
        let reply = serde_json::to_value(serk_core::local_transfer::Reply {
            request_id: id.into(),
            sender: value.clone(),
            nonce: "A".repeat(32),
            ciphertext: "AA".into(),
            authentication: value.clone(),
        })
        .unwrap();
        for line in [
            json!({"id": 1, "type": "status"}),
            json!({"id": 1, "type": "lock"}),
            json!({"id": 1, "type": "checkpoint_offer", "checkpoint_origin": peer[0].1, "checkpoint_request_id": id}),
            json!({"id": 1, "type": "checkpoint_finish", "checkpoint_origin": peer[0].1, "checkpoint_reply": reply}),
            json!({"id": 1, "type": "pair_commit", "pair_origin": peer[0].1, "pair_request_id": id, "pair_commitment": value}),
            json!({"id": 1, "type": "pair_reveal", "pair_origin": peer[0].1, "pair_request_id": id, "pair_public": value, "pair_random": value}),
            json!({"id": 1, "type": "pair_cancel", "pair_origin": peer[0].1, "pair_request_id": id}),
        ] {
            assert!(parse_request(line.to_string().as_bytes()).is_ok(), "{line}");
            for (field, v) in peer {
                let mut mixed = line.clone();
                mixed[field] = json!(v);
                assert!(
                    parse_request(mixed.to_string().as_bytes()).is_err(),
                    "{mixed}"
                );
            }
        }
    }

    #[test]
    fn unparsable_requests_keep_their_id_when_possible() {
        assert_eq!(request_id(br#"{"id":5,"type":"decrypt"}"#), 5);
        assert_eq!(request_id(b"?"), 0);
    }

    #[test]
    fn agent_lines_use_the_service_protocol() {
        let l: Value = serde_json::from_slice(&agent_line(&ExtensionRequest::Status, 4)).unwrap();
        assert_eq!(l, json!({"v": 2, "id": 4, "cmd": "extension_status"}));
        let l: Value = serde_json::from_slice(&agent_line(&ExtensionRequest::Lock, 5)).unwrap();
        assert_eq!(l["cmd"], "lock");
        let req = ExtensionRequest::Unlock {
            recipient: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            request_nonce: "00112233445566778899aabbccddeeff".into(),
            vaults: vec![ExtensionVaultRef {
                vault_id: "w".into(),
                generation: 1,
                key_epoch: 2,
            }],
            v2_vault_ids: vec![],
            origin: "https://example.com".into(),
            account_id: "AQEBAQEBAQEBAQEBAQEBAQ".into(),
        };
        let line = agent_line(&req, 6);
        // サービスがそのまま解釈できる
        let parsed = crate::protocol::parse_request_version(&line, 2).unwrap();
        assert!(matches!(
            parsed.command,
            crate::protocol::Command::ExtensionUnlock { .. }
        ));
        let value = "A".repeat(43);
        for (req, matches) in [
            (
                ExtensionRequest::PairCommit {
                    origin: "https://example.com".into(),
                    request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                    commitment: value.clone(),
                },
                0,
            ),
            (
                ExtensionRequest::PairReveal {
                    origin: "https://example.com".into(),
                    request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                    browser_public: value.clone(),
                    browser_random: value.clone(),
                },
                1,
            ),
            (
                ExtensionRequest::PairCancel {
                    origin: "https://example.com".into(),
                    request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                },
                2,
            ),
        ] {
            let line = agent_line(&req, 7);
            let parsed = crate::protocol::parse_request_version(&line, 2).unwrap();
            match (matches, parsed.command) {
                (0, crate::protocol::Command::PairCommit { origin, .. })
                | (1, crate::protocol::Command::PairReveal { origin, .. })
                | (2, crate::protocol::Command::PairCancel { origin, .. }) => {
                    assert_eq!(origin, "https://example.com");
                }
                (_, other) => panic!("unexpected {other:?}"),
            }
        }
    }

    /// 形 2 の指定が無い要求では、ホストは `v2_vault_ids` を付けずにサービスに送る（ADR 0014 の 9-2）。
    #[test]
    fn unlock_request_without_v2_vault_ids_omits_the_field() {
        let body = br#"{"id":6,"type":"unlock","recipient":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","request_nonce":"00112233445566778899aabbccddeeff","vaults":[{"vault_id":"w","generation":1,"key_epoch":2}],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#;
        let (id, req) = parse_request(body).unwrap();
        let line: Value = serde_json::from_slice(&agent_line(&req, id)).unwrap();
        assert_eq!(
            line,
            json!({
                "v": SERVICE_PROTOCOL_VERSION,
                "id": 6,
                "cmd": "extension_unlock",
                "recipient": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=",
                "request_nonce": "00112233445566778899aabbccddeeff",
                "vaults": [{"vault_id": "w", "generation": 1, "key_epoch": 2}],
                "transfer_origin": "https://example.com",
                "transfer_account_id": "AQEBAQEBAQEBAQEBAQEBAQ",
            })
        );
        assert!(line.get("v2_vault_ids").is_none());
    }

    /// 形 2 で求める Vault は別のフィールドで送り、承認の署名の対象（`vaults`）は変えない（ADR 0014 の 9-2）。
    #[test]
    fn unlock_request_with_v2_vault_ids_forwards_separate_field() {
        let body = br#"{"id":7,"type":"unlock","recipient":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","request_nonce":"00112233445566778899aabbccddeeff","vaults":[{"vault_id":"w","generation":1,"key_epoch":2}],"v2_vault_ids":["vault-c"],"origin":"https://example.com","account_id":"AQEBAQEBAQEBAQEBAQEBAQ"}"#;
        let (id, req) = parse_request(body).unwrap();
        let line: Value = serde_json::from_slice(&agent_line(&req, id)).unwrap();
        assert_eq!(line["v2_vault_ids"], json!(["vault-c"]));
        // 承認の署名の対象の `vaults` は変わらない（形 2 の Vault を vaults に混ぜない）。
        assert_eq!(
            line["vaults"],
            json!([{"vault_id": "w", "generation": 1, "key_epoch": 2}])
        );
    }

    #[test]
    fn only_a_refused_pairing_reveal_is_cancelled() {
        let reveal = ExtensionRequest::PairReveal {
            origin: "https://example.com".into(),
            request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            browser_public: "A".repeat(43),
            browser_random: "A".repeat(43),
        };
        // 拒否・失敗・時間切れ（承認されなかった）は取り消す。
        let line = pair_cancel_after_approval(&reveal, 7, false).unwrap();
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(v["v"], 2);
        assert_eq!(v["id"], 7);
        assert_eq!(v["cmd"], "pair_cancel");
        assert_eq!(v["transfer_origin"], "https://example.com");
        assert_eq!(v["pair_request_id"], "AAAAAAAAAAAAAAAAAAAAAA");
        // サービスがそのまま解釈できる。
        assert!(matches!(
            crate::protocol::parse_request_version(&line, 2)
                .unwrap()
                .command,
            crate::protocol::Command::PairCancel { .. }
        ));
        // 承認されたときは取り消さない（署名を送り直す）。
        assert!(pair_cancel_after_approval(&reveal, 7, true).is_none());
        // ペアリングの明かし以外の要求も取り消さない（解錠・確認値の動きは変えない）。
        for other in [
            ExtensionRequest::Status,
            ExtensionRequest::Lock,
            ExtensionRequest::PairCommit {
                origin: "https://example.com".into(),
                request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                commitment: "A".repeat(43),
            },
            ExtensionRequest::PairCancel {
                origin: "https://example.com".into(),
                request_id: "AAAAAAAAAAAAAAAAAAAAAA".into(),
            },
        ] {
            assert!(pair_cancel_after_approval(&other, 7, false).is_none());
        }
    }

    #[test]
    fn resend_adds_only_the_helper_proof() {
        let request = br#"{"v":2,"id":6,"cmd":"extension_unlock","recipient":"AA=="}"#;
        let reply = br#"{"v":2,"id":6,"ok":false,"error":{"code":"approval_required","approval":{"request":"{}","nonce":"ab","choices":["once"],"expires_in_secs":120,"proof":{"nonce":"ab","choice":"once","signature":"c2ln"}}}}"#;
        let line = resend_with_proof(request, reply).unwrap();
        let v: Value = serde_json::from_slice(&line).unwrap();
        assert_eq!(
            v["approval"],
            json!({"nonce":"ab","choice":"once","signature":"c2ln"})
        );
        assert_eq!(v["recipient"], "AA==");
        // 拒否・失敗（署名なし）では送り直さない
        let denied = br#"{"v":2,"id":6,"ok":false,"error":{"code":"denied","reason":"rejected","message":"x"}}"#;
        assert!(resend_with_proof(request, denied).is_none());
        let unsigned = br#"{"v":2,"id":6,"ok":false,"error":{"code":"approval_required","approval":{"request":"{}","nonce":"ab","choices":["once"],"expires_in_secs":120}}}"#;
        assert!(resend_with_proof(request, unsigned).is_none());
    }

    #[test]
    fn replies_are_reduced_to_result_or_error() {
        let ok = to_extension(9, br#"{"v":2,"id":1,"ok":true,"result":{"x":1}}"#);
        assert_eq!(
            ok,
            json!({"type":"result","id":9,"ok":true,"result":{"x":1}})
        );
        let err = to_extension(
            9,
            br#"{"v":2,"id":1,"ok":false,"error":{"code":"denied","reason":"hello_canceled","message":"m","approval":{"request":"secret"}}}"#,
        );
        assert_eq!(err["error"]["code"], "denied");
        assert_eq!(err["error"]["reason"], "hello_canceled");
        assert!(!err.to_string().contains("secret"));
        assert_eq!(to_extension(9, b"?")["error"]["code"], "internal");
    }

    #[test]
    fn status_is_told_once_per_change() {
        let reply = |locked: bool, epoch: u64, generation: Option<u64>, version: u64| {
            json!({"v":2,"id":1,"ok":true,"result":{
                "locked": locked, "lock_epoch": epoch, "unlock_generation": generation,
                "policy_version": version, "extension_permissions": []}})
            .to_string()
        };
        let mut t = StatusTracker::default();
        let s = |b: String| AgentStatus::from_reply(b.as_bytes()).unwrap();
        let first = t.observe(s(reply(false, 1, Some(4), 2))).unwrap();
        assert_eq!(first["type"], "status");
        assert_eq!(first["unlock_generation"], 4);
        assert!(t.observe(s(reply(false, 1, Some(4), 2))).is_none());
        // ロック、解錠し直し（世代が変わる）、ポリシーの変更は、それぞれ知らせる
        assert!(t.observe(s(reply(true, 2, None, 2))).is_some());
        assert!(t.observe(s(reply(false, 2, Some(5), 2))).is_some());
        assert!(t.observe(s(reply(false, 2, Some(5), 3))).is_some());
        // 失敗の応答は状態として読まない
        assert!(
            AgentStatus::from_reply(br#"{"v":2,"ok":false,"error":{"code":"not_enrolled"}}"#)
                .is_none()
        );
    }

    /// 受け渡しの形は状態として写し、古いサービスが省いた応答では空にする（ADR 0014 の 9-2 の「版の組み合わせ」）。
    #[test]
    fn status_preserves_transfer_formats_and_defaults_empty() {
        let status = |result: Value| {
            AgentStatus::from_reply(
                json!({"v": 2, "id": 1, "ok": true, "result": result})
                    .to_string()
                    .as_bytes(),
            )
            .unwrap()
        };
        let with_formats = status(json!({
            "locked": false, "lock_epoch": 1, "unlock_generation": 2,
            "policy_version": 3, "transfer_formats": [2, 3],
            "unlock_session": "boot-1", "unlock_timeout_secs": 900,
            "extension_permissions": [{"vault_id": "w", "origin": "https://example.com", "account_id": "a"}],
        }));
        assert_eq!(with_formats.transfer_formats, vec![2, 3]);
        // 拡張への知らせにも載せる
        assert_eq!(with_formats.event()["transfer_formats"], json!([2, 3]));
        assert_eq!(with_formats.event()["unlock_session"], "boot-1");
        assert_eq!(with_formats.event()["unlock_timeout_secs"], 900);
        assert_eq!(
            with_formats.event()["extension_permissions"],
            json!([{"vault_id": "w", "origin": "https://example.com", "account_id": "a"}])
        );
        // このフィールドを知らない古いサービス（形 1 だけ）の応答
        let without_formats = status(json!({
            "locked": false, "lock_epoch": 1, "unlock_generation": 2,
            "policy_version": 3,
        }));
        assert!(without_formats.transfer_formats.is_empty());
        // 空なら知らせに載せない
        assert!(without_formats.event().get("transfer_formats").is_none());
        assert!(without_formats.event().get("unlock_session").is_none());
        assert!(without_formats.event().get("unlock_timeout_secs").is_none());
        assert!(
            without_formats
                .event()
                .get("extension_permissions")
                .is_none()
        );
        // 変化の判定にも含まれる（形だけが変わったときも知らせる）
        let mut t = StatusTracker::default();
        assert!(t.observe(without_formats).is_some());
        assert!(t.observe(with_formats.clone()).is_some());
        assert!(t.observe(with_formats).is_none());
    }

    /// MSI が置くマニフェスト（`installer/native-messaging/serk-native-host.json`）が、ホストの名前・
    /// 実行ファイル・拡張の ID とそろっている。`path` は相対で、マニフェストのフォルダから解決される。
    #[test]
    fn installed_manifest_matches_the_host() {
        let m: Value = serde_json::from_str(include_str!(
            "../../../installer/native-messaging/serk-native-host.json"
        ))
        .unwrap();
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["path"], HOST_EXE);
        assert_eq!(m["type"], "stdio");
        assert_eq!(
            m["allowed_origins"],
            json!([format!("chrome-extension://{EXTENSION_ID}/")])
        );
    }

    #[test]
    fn origin_must_be_the_registered_extension() {
        assert!(origin_allowed("chrome-extension://abc/", "abc"));
        assert!(!origin_allowed("chrome-extension://abcd/", "abc"));
        assert!(!origin_allowed("chrome-extension://abc", "abc"));
        assert!(!origin_allowed("--parent-window=0", "abc"));
    }
}
