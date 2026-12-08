//! NDJSON プロトコル。1 行 = 1 リクエスト / 1 レスポンス。
//!
//! リクエスト例：`{"id":1,"cmd":"ping"}`、
//! `{"id":2,"cmd":"hello_verify","mode":"consent","message":"serk: unlock"}`

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// 1 行あたりの上限。これを超える行は読み捨ててエラーを返す（メモリを食い潰されないため）。
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// `hello_verify` の方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifyMode {
    /// `UserConsentVerifier::RequestVerificationAsync`（鍵を作らない本人確認）
    #[default]
    Consent,
    /// `KeyCredentialManager`：`OpenAsync` で既存確認 → 無ければ `RequestCreateAsync`
    /// → `RequestSignAsync` でチャレンジに署名させる（署名の時点で Windows Hello が出る）
    Key,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// 生存確認。Windows Hello のダイアログは出さない。
    Ping,
    /// Windows Hello の利用可否だけを確かめる。ダイアログは出さない。
    HelloCheck,
    /// Windows Hello で本人確認する。ダイアログが出る。
    HelloVerify {
        #[serde(default)]
        mode: VerifyMode,
        #[serde(default)]
        message: Option<String>,
    },
    /// `key` 方式で作った PoC 用の鍵（`serk-poc`）を消す（後片付け用）。
    KeyDelete,
    /// エージェントを終了させる（PoC の後片付け用）。
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(flatten)]
    pub command: Command,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorBody {
    pub code: String,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorBody>,
}

impl Response {
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Self {
            id,
            ok: true,
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<u64>, code: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            id,
            ok: false,
            result: None,
            error: Some(ErrorBody {
                code: code.into(),
                message: message.into(),
            }),
        }
    }

    /// 改行で終わる 1 行の JSON にする。
    pub fn to_line(&self) -> String {
        // Value と String しか含まないので直列化は失敗しない。万一の場合も固定文を返す。
        let mut s = serde_json::to_string(self).unwrap_or_else(|_| {
            r#"{"ok":false,"error":{"code":"internal","message":"serialize failed"}}"#.to_string()
        });
        s.push('\n');
        s
    }
}

/// 1 行を解釈する。失敗したら、そのまま返せるエラーレスポンスを返す。
pub fn parse_request(line: &str) -> Result<Request, Response> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Err(Response::err(None, "bad_request", "empty line"));
    }
    if trimmed.len() > MAX_LINE_BYTES {
        return Err(Response::err(None, "bad_request", "line too long"));
    }
    serde_json::from_str::<Request>(trimmed).map_err(|e| {
        // 入力の中身はエラーに写さない（秘密が混ざっていてもログに残さないため）
        let id = serde_json::from_str::<Value>(trimmed)
            .ok()
            .and_then(|v| v.get("id").and_then(Value::as_u64));
        Response::err(
            id,
            "bad_request",
            format!("invalid request: {}", e.classify_name()),
        )
    })
}

trait ClassifyName {
    fn classify_name(&self) -> &'static str;
}

impl ClassifyName for serde_json::Error {
    fn classify_name(&self) -> &'static str {
        match self.classify() {
            serde_json::error::Category::Io => "io",
            serde_json::error::Category::Syntax => "syntax",
            serde_json::error::Category::Data => "unknown or malformed command",
            serde_json::error::Category::Eof => "eof",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_ping_with_id() {
        let r = parse_request(r#"{"id":7,"cmd":"ping"}"#).unwrap();
        assert_eq!(r.id, Some(7));
        assert_eq!(r.command, Command::Ping);
    }

    #[test]
    fn parses_hello_verify_defaults_to_consent() {
        let r = parse_request(r#"{"cmd":"hello_verify"}"#).unwrap();
        assert_eq!(
            r.command,
            Command::HelloVerify {
                mode: VerifyMode::Consent,
                message: None
            }
        );
    }

    #[test]
    fn parses_hello_verify_key_mode() {
        let r = parse_request(r#"{"cmd":"hello_verify","mode":"key","message":"hi"}"#).unwrap();
        assert_eq!(
            r.command,
            Command::HelloVerify {
                mode: VerifyMode::Key,
                message: Some("hi".into())
            }
        );
    }

    #[test]
    fn parses_cleanup_commands() {
        assert_eq!(
            parse_request(r#"{"cmd":"key_delete"}"#).unwrap().command,
            Command::KeyDelete
        );
        assert_eq!(
            parse_request(r#"{"cmd":"shutdown"}"#).unwrap().command,
            Command::Shutdown
        );
    }

    #[test]
    fn unknown_command_is_bad_request_and_keeps_id() {
        let e = parse_request(r#"{"id":3,"cmd":"dump_secrets"}"#).unwrap_err();
        assert!(!e.ok);
        assert_eq!(e.id, Some(3));
        assert_eq!(e.error.unwrap().code, "bad_request");
    }

    #[test]
    fn error_does_not_echo_input() {
        let e = parse_request(r#"{"cmd":"ping","password":"#).unwrap_err();
        let line = e.to_line();
        assert!(!line.contains("password"));
    }

    #[test]
    fn empty_and_oversized_lines_are_rejected() {
        assert!(parse_request("   ").is_err());
        let big = format!(r#"{{"cmd":"ping","pad":"{}"}}"#, "x".repeat(MAX_LINE_BYTES));
        assert!(parse_request(&big).is_err());
    }

    #[test]
    fn response_line_is_single_line_json() {
        let line = Response::ok(Some(1), json!({"pid": 42})).to_line();
        assert!(line.ends_with('\n'));
        assert_eq!(line.matches('\n').count(), 1);
        let v: Value = serde_json::from_str(line.trim()).unwrap();
        assert_eq!(v["ok"], true);
        assert_eq!(v["result"]["pid"], 42);
        assert!(v.get("error").is_none());
    }
}
