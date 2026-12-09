//! `serk-native-host.exe` の本体：ブラウザ拡張のネイティブメッセージングのホスト（ADR 0014 の 6）。
//!
//! Chrome が、拡張の `chrome.runtime.connectNative("serk.agent")` で起動する。サービスモードの
//! ブリッジ（[`super::bridge`]）と同じく、自分の置き場所がサービスの `ImagePath` のフォルダで
//! `%ProgramFiles%\serk` であることを確かめ、サービスのパイプの所有者がサービスの SID であることを
//! 確かめてから中継する。user モードのエージェントにはつながない。
//!
//! - 拡張から受け付けるのは、状態・解錠・ロックの 3 つだけ（[`crate::native_host::parse_request`]）
//! - 解錠でサービスが承認を求めたら、同じフォルダの承認ヘルパーを起動し、署名を付けて送り直す
//! - [`POLL_SECS`] ごとに状態を照会し、変わったら拡張に知らせる
//! - 拡張がつなぎを閉じる（標準入力が閉じる）と終わる。ホストが終わると、拡張の Port は切れ、拡張はロックする
//!
//! 標準出力に流れるのは、包んだ鍵・状態・エラーだけで、平文の鍵は流れない。

use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::ExitCode;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::Value;
use zeroize::Zeroizing;

use super::bridge::{run_approver, std_handle};
use super::pipe::{connect_service, owner_is_service};
use super::scm::verify_bridge_location;
use super::sys::lookup_account_sid;
use crate::approver::{challenge_in_reply, reply_with_outcome};
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::native_host::{
    AgentStatus, EXTENSION_ID, ExtensionRequest, POLL_SECS, StatusTracker, agent_line,
    decode_length, encode_message, error_message, origin_allowed, parse_request, resend_with_proof,
    to_extension,
};
use crate::pipe::SERVICE_ACCOUNT;
use crate::protocol::MAX_LINE_BYTES;

pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("serk-native-host: {msg}");
            ExitCode::from(1)
        }
    }
}

/// サービスへの接続。
struct Agent {
    writer: File,
    reader: ZeroizingReader<File>,
    reply: Zeroizing<Vec<u8>>,
    next_id: u64,
}

impl Agent {
    /// 1 行を送り、応答の 1 行を返す。
    fn exchange(&mut self, line: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        self.writer
            .write_all(line)
            .and_then(|_| self.writer.write_all(b"\n"))
            .and_then(|_| self.writer.flush())
            .map_err(|e| format!("パイプに書けません: {e}"))?;
        match read_bounded_line(&mut self.reader, MAX_LINE_BYTES, &mut self.reply)
            .map_err(|e| format!("パイプを読めません: {e}"))?
        {
            LineRead::Line => {
                let out = Zeroizing::new(self.reply.to_vec());
                zero_and_clear(&mut self.reply);
                Ok(out)
            }
            LineRead::Eof => Err("常駐エージェントが接続を閉じました".into()),
            LineRead::TooLong => Err("常駐エージェントの応答が上限を超えました".into()),
        }
    }

    fn id(&mut self) -> u64 {
        self.next_id += 1;
        self.next_id
    }
}

fn run() -> Result<(), String> {
    // Chrome は最初の引数に呼んだ拡張の origin を渡す。守りではない（同じユーザーのプロセスも同じ引数で
    // 起動できる）が、登録した拡張でなければ何もせずに終わる
    let origin = std::env::args().nth(1).unwrap_or_default();
    if !origin_allowed(&origin, EXTENSION_ID) {
        return Err("登録した拡張から起動されていません".into());
    }
    let dir = verify_bridge_location()?;
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT)
        .map_err(|e| format!("サービスのアカウントを引けません: {e}"))?;
    let pipe = connect_service()?.ok_or("常駐エージェントのサービスが動いていません")?;
    if !owner_is_service(&pipe, &service_sid)? {
        return Err("パイプの所有者がサービスではないので、何も送らずに終了します".into());
    }
    let mut agent = Agent {
        writer: pipe.try_clone().map_err(|e| e.to_string())?,
        reader: ZeroizingReader::new(pipe),
        reply: Zeroizing::new(Vec::new()),
        next_id: 0,
    };
    let mut stdout = std_handle(&io::stdout());

    // 拡張からのメッセージは別のスレッドで読み、照会の間隔で待つ
    let (tx, rx) = mpsc::channel::<Option<Vec<u8>>>();
    thread::Builder::new()
        .name("serk-native-host-stdin".into())
        .spawn(move || {
            let stdin_file = std_handle(&io::stdin());
            let mut stdin = &*stdin_file;
            loop {
                let mut prefix = [0u8; 4];
                if stdin.read_exact(&mut prefix).is_err() {
                    let _ = tx.send(None);
                    return;
                }
                let body = decode_length(prefix).and_then(|n| {
                    let mut b = vec![0u8; n];
                    stdin
                        .read_exact(&mut b)
                        .map(|()| b)
                        .map_err(|e| e.to_string())
                });
                match body {
                    Ok(b) => {
                        if tx.send(Some(b)).is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        // 枠がずれたら続けられない
                        let _ = tx.send(None);
                        return;
                    }
                }
            }
        })
        .map_err(|e| format!("読み取りのスレッドを作れません: {e}"))?;

    let mut tracker = StatusTracker::default();
    poll(&mut agent, &mut tracker, &mut stdout)?;
    loop {
        match rx.recv_timeout(Duration::from_secs(POLL_SECS)) {
            Ok(Some(body)) => {
                let out = handle(&mut agent, &dir, &body)?;
                send(&mut stdout, &out)?;
            }
            Ok(None) | Err(mpsc::RecvTimeoutError::Disconnected) => return Ok(()),
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        poll(&mut agent, &mut tracker, &mut stdout)?;
    }
}

/// 状態を照会し、変わっていれば拡張に知らせる。照会に失敗したら終わる（拡張はつなぎが切れてロックする）。
fn poll(agent: &mut Agent, tracker: &mut StatusTracker, stdout: &mut File) -> Result<(), String> {
    let id = agent.id();
    let reply = agent.exchange(&agent_line(&ExtensionRequest::Status, id))?;
    let status = AgentStatus::from_reply(&reply)
        .ok_or("常駐エージェントの状態を読めません（未登録など）")?;
    if let Some(ev) = tracker.observe(status) {
        send(stdout, &ev)?;
    }
    Ok(())
}

/// 拡張からの 1 つの要求を処理し、拡張への応答を返す。
fn handle(agent: &mut Agent, dir: &Path, body: &[u8]) -> Result<Value, String> {
    let (id, req) = match parse_request(body) {
        Ok(r) => r,
        Err(m) => return Ok(error_message(0, "bad_request", &m)),
    };
    let line = agent_line(&req, agent.id());
    let mut reply = agent.exchange(&line)?;
    if let Some(challenge) = challenge_in_reply(&reply) {
        // サービスが承認を求めた：承認ヘルパーの署名を付けて送り直す（ブリッジと CLI の役目をまとめて持つ）
        let rewritten = reply_with_outcome(&challenge, run_approver(dir, &challenge));
        reply = match resend_with_proof(&line, &rewritten) {
            Some(resend) => agent.exchange(&resend)?,
            None => rewritten,
        };
    }
    Ok(to_extension(id, &reply))
}

fn send(stdout: &mut File, v: &Value) -> Result<(), String> {
    let out = encode_message(v)?;
    stdout
        .write_all(&out)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("拡張に書けません: {e}"))
}
