//! エージェントと CLI（WSL2 側はブリッジ経由）のあいだの IPC プロトコル。
//!
//! # フレーミング
//!
//! NDJSON（1 行 = 1 つの JSON）。リクエストもレスポンスも、改行（`\n`）で終わる 1 行にする。
//! 1 行の上限は [`MAX_LINE_BYTES`]（64 KiB）。上限を超えた行は改行まで読み捨て、
//! その行にだけ `bad_request` を 1 回返す（途中で打ち切ると、行の残りが次のリクエストとして
//! 解釈され、ブリッジを使い回したときに応答の対応がずれるため）。
//!
//! # 版
//!
//! リクエストには必ず `"v": 1` を入れる。無い、または対応していない版なら
//! `unsupported_version` を返す。レスポンスにも `"v"` を入れる。
//!
//! ```text
//! → {"v":1,"id":1,"cmd":"ping"}
//! ← {"v":1,"id":1,"ok":true,"result":{"pong":true,...}}
//! → {"v":1,"id":2,"cmd":"get_key","key_id":"dev-vault-key","intent":"serk run"}
//! ← {"v":1,"id":2,"ok":false,"error":{"code":"locked","message":"..."}}
//! ```
//!
//! エラーの文に入力の中身を写さない（秘密が混ざってもログや画面に残さないため）。

use std::fmt;
use std::io::{self, BufRead};

use serde::de::Deserializer;
use serde::ser::{SerializeMap, Serializer};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use zeroize::Zeroizing;

/// プロトコルの版。互換性の無い変更をしたら上げる。
pub const PROTOCOL_VERSION: u32 = 1;
/// 1 行（リクエスト・レスポンスとも）の上限。改行を含まない。
pub const MAX_LINE_BYTES: usize = 64 * 1024;
/// `vault_id`・`key_id` の上限（バイト）。
pub const MAX_ID_LEN: usize = 128;
/// `item_id` の上限（バイト）。
pub const MAX_ITEM_ID_LEN: usize = 256;
/// `intent`・`declared_caller.command` の上限（バイト）。
pub const MAX_TEXT_LEN: usize = 512;
/// `store_key` で預けられる鍵の長さの上限（base64 を解いたあとのバイト数）。
pub const MAX_KEY_MATERIAL_LEN: usize = 4096;

/// 承認を求める操作の種別。承認ダイアログに表示する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Read,
    Write,
}

impl Operation {
    /// 承認ダイアログに出す呼び名。
    pub fn label(self) -> &'static str {
        match self {
            Operation::Read => "読み取り",
            Operation::Write => "書き込み",
        }
    }
}

/// WSL 側の呼び出し元が自分で書いて送る情報。
///
/// エージェントからは確かめられない**自己申告**で、承認ダイアログには「申告」と明示して出す。
/// エージェントが確かめられるのは、パイプの相手（Windows 側のブリッジ）の PID とトークンだけ。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeclaredCaller {
    /// WSL 側のプロセスの PID（申告）。
    #[serde(default)]
    pub pid: Option<u32>,
    /// WSL 側のコマンド（申告）。
    #[serde(default)]
    pub command: Option<String>,
}

/// 秘密の文字列。`Debug` に中身を出さず、破棄時にゼロ化する。
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Zeroizing<String>);

impl SecretString {
    pub fn new(s: String) -> Self {
        Self(Zeroizing::new(s))
    }

    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString(<redacted>)")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        String::deserialize(d).map(Self::new)
    }
}

/// CLI からエージェントへの要求。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Command {
    /// 生存確認。Windows Hello のダイアログは出さない。
    Ping,
    /// ロック状態と、解錠の残り時間を返す。
    Status,
    /// Windows Hello で本人確認し、ローカルのアンロック鍵を DPAPI から取り出して解錠する。
    Unlock,
    /// ロックし、メモリ上の鍵とグラントをゼロ化する。
    Lock,
    /// Vault の操作を承認してもらう（高機密 Vault では毎回 Windows Hello を求める）。
    Authorize {
        vault_id: String,
        #[serde(default)]
        item_id: Option<String>,
        operation: Operation,
        #[serde(default)]
        declared_caller: Option<DeclaredCaller>,
        /// 呼び出し元が示す理由（`--intent`）。承認ダイアログに表示する。
        #[serde(default)]
        intent: Option<String>,
        /// 承認ダイアログで承認されたときに、何秒間同じ Vault・操作を許すか。
        /// 省略か 0 なら「今回のみ」。ポリシーの上限で切り詰める。
        #[serde(default)]
        grant_secs: Option<u64>,
    },
    /// 鍵を預ける。解錠中だけ受け付け、Vault への書き込みとして承認を求める。
    StoreKey {
        key_id: String,
        vault_id: String,
        /// 鍵の中身（base64）。
        material: SecretString,
        /// 真なら、アンロック鍵で封印してディスクにも保存する（次回の解錠で戻る）。
        #[serde(default)]
        persist: bool,
        #[serde(default)]
        declared_caller: Option<DeclaredCaller>,
        #[serde(default)]
        intent: Option<String>,
        #[serde(default)]
        grant_secs: Option<u64>,
    },
    /// 預けた鍵を取り出す。鍵の Vault への読み取りとして承認を求める。
    GetKey {
        key_id: String,
        #[serde(default)]
        item_id: Option<String>,
        #[serde(default)]
        declared_caller: Option<DeclaredCaller>,
        #[serde(default)]
        intent: Option<String>,
        #[serde(default)]
        grant_secs: Option<u64>,
    },
    /// メモリ上の鍵をゼロ化してエージェントを終了する。
    Shutdown,
}

/// 1 行のリクエスト。
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Request {
    /// プロトコルの版（必須）。
    pub v: u32,
    /// 応答に写す相関 ID（任意）。
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(flatten)]
    pub command: Command,
}

/// エラーの種別。CLI はこれで分岐する。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// 解釈できない・上限を超えた・値が不正なリクエスト。
    BadRequest,
    /// `v` が無いか、対応していない版。
    UnsupportedVersion,
    /// エージェントがロックされている（`unlock` が要る）。
    Locked,
    /// 承認されなかった（ダイアログの取り消し・本人確認の失敗）。
    Denied,
    /// 指定された鍵が無い。
    NotFound,
    /// Windows Hello が使えない・呼び出しに失敗した。
    HelloUnavailable,
    /// アンロック鍵を取り出せない（Windows Hello の鍵が作り直された、など）。
    UnlockKeyUnavailable,
    /// エージェントの内部エラー。
    Internal,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            ErrorCode::BadRequest => "bad_request",
            ErrorCode::UnsupportedVersion => "unsupported_version",
            ErrorCode::Locked => "locked",
            ErrorCode::Denied => "denied",
            ErrorCode::NotFound => "not_found",
            ErrorCode::HelloUnavailable => "hello_unavailable",
            ErrorCode::UnlockKeyUnavailable => "unlock_key_unavailable",
            ErrorCode::Internal => "internal",
        }
    }
}

/// エラーの中身。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErrorBody {
    pub code: ErrorCode,
    pub message: String,
}

/// `get_key` の結果。鍵の中身を持つので、破棄時にゼロ化する。
#[derive(Clone, PartialEq, Eq)]
pub struct KeyPayload {
    pub key_id: String,
    pub vault_id: String,
    /// 鍵の中身（base64）。
    pub material_b64: Zeroizing<String>,
}

impl fmt::Debug for KeyPayload {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyPayload")
            .field("key_id", &self.key_id)
            .field("vault_id", &self.vault_id)
            .field("material_b64", &"<redacted>")
            .finish()
    }
}

/// 成功したときの結果。
#[derive(Debug, Clone, PartialEq)]
pub enum Payload {
    Json(Value),
    Key(KeyPayload),
}

/// エージェントから CLI への応答。
#[derive(Debug, Clone, PartialEq)]
pub struct Response {
    pub id: Option<u64>,
    pub body: Result<Payload, ErrorBody>,
}

impl Response {
    pub fn ok(id: Option<u64>, result: Value) -> Self {
        Self {
            id,
            body: Ok(Payload::Json(result)),
        }
    }

    pub fn key(id: Option<u64>, key: KeyPayload) -> Self {
        Self {
            id,
            body: Ok(Payload::Key(key)),
        }
    }

    pub fn err(id: Option<u64>, code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            id,
            body: Err(ErrorBody {
                code,
                message: message.into(),
            }),
        }
    }

    /// エラーなら、その種別。
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.body.as_ref().err().map(|e| e.code)
    }

    /// 改行で終わる 1 行の JSON にする。鍵を含み得るので、ゼロ化するバッファで返す。
    ///
    /// 直列化に失敗したときと、上限（[`MAX_LINE_BYTES`]）を超えたときは、固定の `internal` エラーを返す。
    pub fn to_line(&self) -> Zeroizing<Vec<u8>> {
        // 再確保で古いバッファ（鍵を含み得る）がゼロ化されずに残らないよう、上限ぶんを先に確保する
        let mut buf = Zeroizing::new(Vec::with_capacity(MAX_LINE_BYTES + 1));
        let ok = serde_json::to_writer(&mut *buf, self).is_ok() && buf.len() <= MAX_LINE_BYTES;
        if !ok {
            buf.clear();
            buf.extend_from_slice(INTERNAL_ERROR_LINE.as_bytes());
        }
        buf.push(b'\n');
        buf
    }
}

const INTERNAL_ERROR_LINE: &str =
    r#"{"v":1,"ok":false,"error":{"code":"internal","message":"failed to encode response"}}"#;

impl Serialize for Response {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        map.serialize_entry("v", &PROTOCOL_VERSION)?;
        if let Some(id) = self.id {
            map.serialize_entry("id", &id)?;
        }
        match &self.body {
            Ok(Payload::Json(v)) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("result", v)?;
            }
            Ok(Payload::Key(k)) => {
                map.serialize_entry("ok", &true)?;
                map.serialize_entry("result", &KeyPayloadSer(k))?;
            }
            Err(e) => {
                map.serialize_entry("ok", &false)?;
                map.serialize_entry("error", &ErrorSer(e))?;
            }
        }
        map.end()
    }
}

struct KeyPayloadSer<'a>(&'a KeyPayload);

impl Serialize for KeyPayloadSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(3))?;
        map.serialize_entry("key_id", &self.0.key_id)?;
        map.serialize_entry("vault_id", &self.0.vault_id)?;
        map.serialize_entry("material", self.0.material_b64.as_str())?;
        map.end()
    }
}

struct ErrorSer<'a>(&'a ErrorBody);

impl Serialize for ErrorSer<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(Some(2))?;
        map.serialize_entry("code", self.0.code.as_str())?;
        map.serialize_entry("message", &self.0.message)?;
        map.end()
    }
}

/// 上限を超えた行に返すエラー。
pub fn too_long_response() -> Response {
    Response::err(None, ErrorCode::BadRequest, "line too long")
}

/// 1 行（改行を含まないバイト列）を解釈し、値を検査する。
/// 失敗したら、そのまま返せるエラーレスポンスを返す。
pub fn parse_request(line: &[u8]) -> Result<Request, Response> {
    let bad = |id, m: &str| Response::err(id, ErrorCode::BadRequest, m);
    let text = std::str::from_utf8(line).map_err(|_| bad(None, "invalid request: not utf-8"))?;
    let text = text.trim();
    if text.is_empty() {
        return Err(bad(None, "empty line"));
    }
    if text.len() > MAX_LINE_BYTES {
        return Err(bad(None, "line too long"));
    }
    let value: Value = serde_json::from_str(text)
        .map_err(|e| bad(None, &format!("invalid request: {}", category(&e))))?;
    let id = value.get("id").and_then(Value::as_u64);
    match value.get("v") {
        None => {
            return Err(Response::err(
                id,
                ErrorCode::UnsupportedVersion,
                format!("missing protocol version \"v\" (supported: {PROTOCOL_VERSION})"),
            ));
        }
        Some(v) if v.as_u64() != Some(u64::from(PROTOCOL_VERSION)) => {
            return Err(Response::err(
                id,
                ErrorCode::UnsupportedVersion,
                format!("unsupported protocol version (supported: {PROTOCOL_VERSION})"),
            ));
        }
        Some(_) => {}
    }
    let req: Request = serde_json::from_value(value)
        .map_err(|e| bad(id, &format!("invalid request: {}", category(&e))))?;
    req.command
        .validate()
        .map_err(|m| bad(id, &format!("invalid request: {m}")))?;
    Ok(req)
}

/// serde_json のエラーを、入力の中身を含まない短い分類にする。
fn category(e: &serde_json::Error) -> &'static str {
    match e.classify() {
        serde_json::error::Category::Io => "io",
        serde_json::error::Category::Syntax => "syntax",
        serde_json::error::Category::Data => "unknown command or malformed fields",
        serde_json::error::Category::Eof => "eof",
    }
}

/// `vault_id`・`key_id` として受け付ける形か。英数字と `.` `_` `-` `:` だけ。
pub fn is_valid_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_ID_LEN
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

fn check_id(field: &'static str, s: &str) -> Result<(), String> {
    if is_valid_id(s) {
        Ok(())
    } else {
        Err(format!(
            "{field} must be 1-{MAX_ID_LEN} bytes of [A-Za-z0-9._:-]"
        ))
    }
}

fn check_text(field: &'static str, s: Option<&str>, max: usize) -> Result<(), String> {
    match s {
        Some(s) if s.len() > max => Err(format!("{field} is longer than {max} bytes")),
        _ => Ok(()),
    }
}

fn check_caller(c: Option<&DeclaredCaller>) -> Result<(), String> {
    check_text(
        "declared_caller.command",
        c.and_then(|c| c.command.as_deref()),
        MAX_TEXT_LEN,
    )
}

impl Command {
    /// 値の長さと形を検査する。
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Command::Ping
            | Command::Status
            | Command::Unlock
            | Command::Lock
            | Command::Shutdown => Ok(()),
            Command::Authorize {
                vault_id,
                item_id,
                declared_caller,
                intent,
                ..
            } => {
                check_id("vault_id", vault_id)?;
                check_text("item_id", item_id.as_deref(), MAX_ITEM_ID_LEN)?;
                check_caller(declared_caller.as_ref())?;
                check_text("intent", intent.as_deref(), MAX_TEXT_LEN)
            }
            Command::StoreKey {
                key_id,
                vault_id,
                material,
                declared_caller,
                intent,
                ..
            } => {
                check_id("key_id", key_id)?;
                check_id("vault_id", vault_id)?;
                // base64 のまま上限を見る（解いたあとの長さは呼び出し側で確かめる）
                if material.expose().is_empty()
                    || material.expose().len() > MAX_KEY_MATERIAL_LEN.div_ceil(3) * 4
                {
                    return Err(format!(
                        "material must be 1-{MAX_KEY_MATERIAL_LEN} bytes (base64)"
                    ));
                }
                check_caller(declared_caller.as_ref())?;
                check_text("intent", intent.as_deref(), MAX_TEXT_LEN)
            }
            Command::GetKey {
                key_id,
                item_id,
                declared_caller,
                intent,
                ..
            } => {
                check_id("key_id", key_id)?;
                check_text("item_id", item_id.as_deref(), MAX_ITEM_ID_LEN)?;
                check_caller(declared_caller.as_ref())?;
                check_text("intent", intent.as_deref(), MAX_TEXT_LEN)
            }
        }
    }
}

/// [`read_bounded_line`] の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineRead {
    /// 相手が閉じた（何も読めなかった）。
    Eof,
    /// 上限以内の 1 行を `buf` に読んだ（改行は含まない）。
    Line,
    /// 上限を超えた行を、改行（または EOF）まで読み捨てた。`buf` は空。
    TooLong,
}

/// 改行で区切られた 1 行を、`max` バイトまで読む。
///
/// 上限を超えた行は、改行まで読み捨てて [`LineRead::TooLong`] を返す。
/// 読み捨てるあいだも `buf` は `max` バイトを超えて伸ばさない。
/// 改行の直前の `\r` は取り除く。改行の無い最後の行も 1 行として扱う。
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max: usize,
    buf: &mut Vec<u8>,
) -> io::Result<LineRead> {
    buf.clear();
    let mut too_long = false;
    let mut read_any = false;
    // 読んだ塊の末尾の `\r`。次の塊が改行で始まれば行末として捨て、そうでなければ中身として足す。
    // 行末の `\r` を上限に数えないため（上限ちょうどの行を CRLF で送っても通す）
    let mut cr_held = false;
    let append = |bytes: &[u8], buf: &mut Vec<u8>, too_long: &mut bool| {
        if *too_long {
            return;
        }
        if buf.len() + bytes.len() > max {
            *too_long = true;
            zero_and_clear(buf);
        } else {
            buf.extend_from_slice(bytes);
        }
    };
    loop {
        let chunk = match reader.fill_buf() {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            if cr_held {
                append(b"\r", buf, &mut too_long);
            }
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
        let raw = &chunk[..if done { used - 1 } else { used }];
        let held = std::mem::take(&mut cr_held);
        if held && !(done && raw.is_empty()) {
            append(b"\r", buf, &mut too_long);
        }
        let data = match raw.split_last() {
            Some((b'\r', rest)) => {
                cr_held = !done;
                rest
            }
            _ => raw,
        };
        append(data, buf, &mut too_long);
        reader.consume(used);
        if done {
            return Ok(if too_long {
                LineRead::TooLong
            } else {
                LineRead::Line
            });
        }
    }
}

/// 鍵を含み得るバッファをゼロ化して空にする（容量は残す）。
pub fn zero_and_clear(buf: &mut Vec<u8>) {
    use zeroize::Zeroize;
    buf.as_mut_slice().zeroize();
    buf.clear();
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

    fn line_json(resp: &Response) -> Value {
        let line = resp.to_line();
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(line.iter().filter(|&&b| b == b'\n').count(), 1);
        serde_json::from_slice(&line).unwrap()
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
    fn framing_boundary_at_exact_limit() {
        for cap in [1, 2, 7, 4096] {
            // ちょうど上限は通り、1 バイト超えると読み捨てる。CRLF の `\r` は数えない
            let got = read_all(b"abcd\nabcd\r\nabcde\nab", 4, cap);
            assert_eq!(
                got,
                vec![
                    (LineRead::Line, b"abcd".to_vec()),
                    (LineRead::Line, b"abcd".to_vec()),
                    (LineRead::TooLong, vec![]),
                    (LineRead::Line, b"ab".to_vec()),
                ],
                "cap={cap}"
            );
        }
    }

    #[test]
    fn oversized_last_line_without_newline_is_too_long() {
        let got = read_all(b"abcdef", 4, 2);
        assert_eq!(got, vec![(LineRead::TooLong, vec![])]);
    }

    #[test]
    fn real_limit_accepts_64kib_and_rejects_one_more() {
        let mut input = vec![b'a'; MAX_LINE_BYTES];
        input.push(b'\n');
        input.extend(vec![b'b'; MAX_LINE_BYTES + 1]);
        input.push(b'\n');
        input.extend_from_slice(b"{}\n");
        let got = read_all(&input, MAX_LINE_BYTES, 8192);
        assert_eq!(got.len(), 3);
        assert_eq!(got[0].0, LineRead::Line);
        assert_eq!(got[0].1.len(), MAX_LINE_BYTES);
        assert_eq!(got[1], (LineRead::TooLong, vec![]));
        assert_eq!(got[2], (LineRead::Line, b"{}".to_vec()));
    }

    #[test]
    fn parses_versioned_ping_with_id() {
        let r = parse_request(br#"{"v":1,"id":7,"cmd":"ping"}"#).unwrap();
        assert_eq!(r.id, Some(7));
        assert_eq!(r.command, Command::Ping);
    }

    #[test]
    fn missing_or_unknown_version_is_rejected_and_keeps_id() {
        let e = parse_request(br#"{"id":3,"cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
        assert_eq!(e.id, Some(3));
        let e = parse_request(br#"{"v":2,"id":4,"cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
        assert_eq!(e.id, Some(4));
        let e = parse_request(br#"{"v":"1","cmd":"ping"}"#).unwrap_err();
        assert_eq!(e.error_code(), Some(ErrorCode::UnsupportedVersion));
    }

    #[test]
    fn parses_authorize_with_declared_caller() {
        let r = parse_request(
            br#"{"v":1,"cmd":"authorize","vault_id":"prod","item_id":"db","operation":"read",
                "declared_caller":{"pid":42,"command":"serk run -- deploy"},"intent":"deploy","grant_secs":300}"#,
        )
        .unwrap();
        assert_eq!(
            r.command,
            Command::Authorize {
                vault_id: "prod".into(),
                item_id: Some("db".into()),
                operation: Operation::Read,
                declared_caller: Some(DeclaredCaller {
                    pid: Some(42),
                    command: Some("serk run -- deploy".into())
                }),
                intent: Some("deploy".into()),
                grant_secs: Some(300),
            }
        );
    }

    #[test]
    fn parses_store_and_get_key() {
        let r = parse_request(
            br#"{"v":1,"cmd":"store_key","key_id":"k1","vault_id":"dev","material":"AAEC","persist":true}"#,
        )
        .unwrap();
        match r.command {
            Command::StoreKey {
                key_id,
                material,
                persist,
                ..
            } => {
                assert_eq!(key_id, "k1");
                assert_eq!(material.expose(), "AAEC");
                assert!(persist);
                assert_eq!(format!("{material:?}"), "SecretString(<redacted>)");
            }
            other => panic!("unexpected {other:?}"),
        }
        let r = parse_request(br#"{"v":1,"cmd":"get_key","key_id":"k1"}"#).unwrap();
        assert!(matches!(r.command, Command::GetKey { .. }));
    }

    #[test]
    fn parses_simple_commands() {
        for (cmd, want) in [
            ("status", Command::Status),
            ("unlock", Command::Unlock),
            ("lock", Command::Lock),
            ("shutdown", Command::Shutdown),
        ] {
            let line = format!(r#"{{"v":1,"cmd":"{cmd}"}}"#);
            assert_eq!(parse_request(line.as_bytes()).unwrap().command, want);
        }
    }

    #[test]
    fn unknown_command_is_bad_request_and_keeps_id() {
        let e = parse_request(br#"{"v":1,"id":3,"cmd":"dump_secrets"}"#).unwrap_err();
        assert_eq!(e.id, Some(3));
        assert_eq!(e.error_code(), Some(ErrorCode::BadRequest));
    }

    #[test]
    fn invalid_ids_and_long_fields_are_rejected() {
        for bad in [
            r#"{"v":1,"cmd":"authorize","vault_id":"","operation":"read"}"#,
            r#"{"v":1,"cmd":"authorize","vault_id":"a b","operation":"read"}"#,
            r#"{"v":1,"cmd":"authorize","vault_id":"..\\x","operation":"read"}"#,
            r#"{"v":1,"cmd":"get_key","key_id":"k\n"}"#,
            r#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"v","material":""}"#,
        ] {
            let e = parse_request(bad.as_bytes()).unwrap_err();
            assert_eq!(e.error_code(), Some(ErrorCode::BadRequest), "{bad}");
        }
        let long_id = format!(
            r#"{{"v":1,"cmd":"get_key","key_id":"{}"}}"#,
            "a".repeat(MAX_ID_LEN + 1)
        );
        assert!(parse_request(long_id.as_bytes()).is_err());
        let long_intent = format!(
            r#"{{"v":1,"cmd":"authorize","vault_id":"v","operation":"read","intent":"{}"}}"#,
            "x".repeat(MAX_TEXT_LEN + 1)
        );
        assert!(parse_request(long_intent.as_bytes()).is_err());
        let ok_intent = format!(
            r#"{{"v":1,"cmd":"authorize","vault_id":"v","operation":"read","intent":"{}"}}"#,
            "x".repeat(MAX_TEXT_LEN)
        );
        assert!(parse_request(ok_intent.as_bytes()).is_ok());
    }

    #[test]
    fn non_utf8_empty_and_oversized_are_bad_request() {
        for line in [&[0xff, 0xfe][..], b"   ", b"{not json"] {
            assert_eq!(
                parse_request(line).unwrap_err().error_code(),
                Some(ErrorCode::BadRequest)
            );
        }
        let big = format!(
            r#"{{"v":1,"cmd":"ping","pad":"{}"}}"#,
            "x".repeat(MAX_LINE_BYTES)
        );
        assert_eq!(
            parse_request(big.as_bytes()).unwrap_err().error_code(),
            Some(ErrorCode::BadRequest)
        );
    }

    #[test]
    fn error_does_not_echo_input() {
        for line in [
            &br#"{"v":1,"cmd":"ping","password":"#[..],
            br#"{"v":1,"cmd":"store_key","key_id":"k","vault_id":"v","material":"c2VjcmV0","extra":"#,
            br#"{"v":1,"cmd":"no_such","material":"c2VjcmV0"}"#,
        ] {
            let e = parse_request(line).unwrap_err();
            let out = String::from_utf8(e.to_line().to_vec()).unwrap();
            assert!(!out.contains("password"));
            assert!(!out.contains("c2VjcmV0"));
        }
    }

    #[test]
    fn response_wire_format() {
        let v = line_json(&Response::ok(Some(1), json!({"pong": true})));
        assert_eq!(v, json!({"v":1,"id":1,"ok":true,"result":{"pong":true}}));
        let v = line_json(&Response::err(None, ErrorCode::Locked, "locked"));
        assert_eq!(
            v,
            json!({"v":1,"ok":false,"error":{"code":"locked","message":"locked"}})
        );
        let key = KeyPayload {
            key_id: "k".into(),
            vault_id: "dev".into(),
            material_b64: Zeroizing::new("AAEC".into()),
        };
        assert!(!format!("{key:?}").contains("AAEC"));
        let v = line_json(&Response::key(Some(2), key));
        assert_eq!(
            v,
            json!({"v":1,"id":2,"ok":true,"result":{"key_id":"k","vault_id":"dev","material":"AAEC"}})
        );
    }

    #[test]
    fn oversized_response_becomes_internal_error() {
        let resp = Response::ok(None, json!({"pad": "x".repeat(MAX_LINE_BYTES)}));
        let v = line_json(&resp);
        assert_eq!(v["error"]["code"], "internal");
    }
}
