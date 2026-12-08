//! NDJSON プロトコル。1 行 = 1 リクエスト / 1 レスポンス。
//!
//! リクエスト例：`{"id":1,"cmd":"ping"}`、
//! `{"id":2,"cmd":"hello_verify","mode":"consent","message":"serk: unlock"}`

use std::io::{self, BufRead};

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

/// [`read_bounded_line`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRead {
    /// 相手が閉じた（何も読めなかった）
    Eof,
    /// 上限以内の 1 行を `buf` に読んだ（改行は含まない）
    Line,
    /// 上限を超えた行を、改行（または EOF）まで読み捨てた。`buf` は空
    TooLong,
}

/// 改行で区切られた 1 行を、`max` バイトまで読む。
///
/// 上限を超えた行は、改行まで読み捨てて [`LineRead::TooLong`] を返す。
/// 途中で打ち切ると、行の残りが次のリクエストとして解釈され、応答の対応がずれるため。
/// 読み捨てるあいだもメモリは `max` バイトを超えて使わない。
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    let mut read_any = false;
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            // EOF。改行の無い最後の行も 1 行として扱う
            return Ok(match (read_any, too_long) {
                (false, _) => LineRead::Eof,
                (true, true) => LineRead::TooLong,
                (true, false) => LineRead::Line,
            });
        }
        read_any = true;
        let (used, done) = match chunk.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (chunk.len(), false),
        };
        let data = &chunk[..if done { used - 1 } else { used }];
        if !too_long {
            if buf.len() + data.len() > max {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(data);
            }
        }
        reader.consume(used);
        if done {
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

/// 上限を超えた行に返すエラーレスポンス。
pub fn too_long_response() -> Response {
    Response::err(None, "bad_request", "line too long")
}

/// バイト列の 1 行を解釈する。UTF-8 でなければ `bad_request`。
pub fn parse_request_bytes(line: &[u8]) -> Result<Request, Response> {
    match std::str::from_utf8(line) {
        Ok(s) => parse_request(s),
        Err(_) => Err(Response::err(
            None,
            "bad_request",
            "invalid request: not utf-8",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::BufReader;

    fn read_all(input: &[u8], max: usize, cap: usize) -> Vec<(LineRead, Vec<u8>)> {
        // cap で BufReader の内部バッファを小さくし、行が複数回の fill_buf にまたがる場合も試す
        let mut r = BufReader::with_capacity(cap, input);
        let mut out = Vec::new();
        let mut buf = Vec::new();
        loop {
            let k = read_bounded_line(&mut r, max, &mut buf).unwrap();
            if k == LineRead::Eof {
                return out;
            }
            out.push((k, buf.clone()));
        }
    }

    #[test]
    fn bounded_line_splits_lines_and_strips_crlf() {
        for cap in [1, 3, 64] {
            let got = read_all(b"ab\r\ncd\nlast", 10, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::Line, b"ab".to_vec()),
                    (LineRead::Line, b"cd".to_vec()),
                    (LineRead::Line, b"last".to_vec()),
                ]
            );
        }
    }

    #[test]
    fn oversized_line_is_discarded_up_to_newline_once() {
        for cap in [1, 4, 8192] {
            let mut input = vec![b'x'; 50];
            input.extend_from_slice(b"\n{\"cmd\":\"ping\"}\n");
            let got = read_all(&input, 16, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::TooLong, vec![]),
                    (LineRead::Line, br#"{"cmd":"ping"}"#.to_vec()),
                ],
                "cap={cap}"
            );
        }
    }

    #[test]
    fn line_exactly_at_limit_is_accepted() {
        let got = read_all(b"abcd\nabcde\n", 4, 2);
        assert_eq!(
            got,
            vec![
                (LineRead::Line, b"abcd".to_vec()),
                (LineRead::TooLong, vec![])
            ]
        );
    }

    #[test]
    fn non_utf8_is_bad_request() {
        let e = parse_request_bytes(&[0xff, 0xfe]).unwrap_err();
        assert_eq!(e.error.unwrap().code, "bad_request");
    }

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
