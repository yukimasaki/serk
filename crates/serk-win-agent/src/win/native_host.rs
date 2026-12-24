//! `serk-native-host.exe` の本体：ブラウザ拡張のネイティブメッセージングのホスト（ADR 0014 の 6）。
//!
//! Chrome が、拡張の `chrome.runtime.connectNative("serk.agent")` で起動する。サービスモードの
//! ブリッジ（[`super::bridge`]）と同じく、自分の置き場所がサービスの `ImagePath` のフォルダで
//! `%ProgramFiles%\serk` であることを確かめ、サービスのパイプの所有者がサービスの SID であることを
//! 確かめてから中継する。user モードのエージェントにはつながない。
//!
//! - 拡張から受け付けるのは、[`crate::native_host::parse_request`] が許す要求だけ（状態・解錠・ロック・
//!   確認値の引き継ぎ・ペアリング）。ペアリングの開始と状態の照会は、CLI だけが送れる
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
use crate::approver::{HelperOutcome, ReplyChallenge, challenge_in_reply, reply_with_outcome};
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::native_host::{
    AgentStatus, EXTENSION_ID, ExtensionRequest, POLL_SECS, StatusTracker, agent_line,
    decode_length, encode_message, error_message, origin_allowed, pair_cancel_after_approval,
    parse_request, request_id, resend_with_proof, to_extension,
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
            LineRead::Eof => Err("Windows サービスが接続を閉じました".into()),
            LineRead::TooLong => Err("Windows サービスの応答が上限を超えました".into()),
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
        return Err("登録した拡張機能から起動されていません".into());
    }
    let dir = verify_bridge_location()?;
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT)
        .map_err(|e| format!("サービスのアカウントを引けません: {e}"))?;
    let pipe = connect_service()?.ok_or("Windows サービスが動いていません")?;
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

    // 拡張からのメッセージと承認ヘルパーの結果は、別のスレッドから 1 本の通り道で受け、照会の間隔で待つ。
    // 承認の画面を出しているあいだも、照会とロックの要求の処理を止めない
    let (tx, rx) = mpsc::channel::<Event>();
    let stdin_tx = tx.clone();
    thread::Builder::new()
        .name("serk-native-host-stdin".into())
        .spawn(move || {
            let stdin_file = std_handle(&io::stdin());
            let mut stdin = &*stdin_file;
            loop {
                let mut prefix = [0u8; 4];
                if stdin.read_exact(&mut prefix).is_err() {
                    let _ = stdin_tx.send(Event::Closed);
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
                        if stdin_tx.send(Event::Message(b)).is_err() {
                            return;
                        }
                    }
                    Err(_) => {
                        // 枠がずれたら続けられない
                        let _ = stdin_tx.send(Event::Closed);
                        return;
                    }
                }
            }
        })
        .map_err(|e| format!("読み取りのスレッドを作れません: {e}"))?;

    let mut tracker = StatusTracker::default();
    // 承認ヘルパーの結果を待っている解錠（1 つだけ）
    let mut waiting: Option<Waiting> = None;
    poll(&mut agent, &mut tracker, &mut stdout)?;
    loop {
        match rx.recv_timeout(Duration::from_secs(POLL_SECS)) {
            Ok(Event::Message(body)) => {
                if let Some(out) = handle(&mut agent, &dir, &body, waiting.is_some(), &tx)? {
                    match out {
                        Handled::Reply(v) => send(&mut stdout, &v)?,
                        Handled::Waiting(w) => waiting = Some(w),
                    }
                }
            }
            Ok(Event::Approver(outcome)) => {
                if let Some(w) = waiting.take() {
                    let rewritten = reply_with_outcome(&w.challenge, outcome);
                    let resend = resend_with_proof(&w.line, &rewritten);
                    if let Some(cancel) =
                        pair_cancel_after_approval(&w.request, w.service_id, resend.is_some())
                    {
                        // 拒否・失敗・時間切れ：ペアリングの要求なら、鍵をサービスのメモリに残さないよう
                        // 取り消す。取り消しの失敗は、拡張への応答を変えない（#277）。
                        let _ = agent.exchange(&cancel);
                    }
                    let reply = match resend {
                        Some(resend) => agent.exchange(&resend)?,
                        None => rewritten,
                    };
                    send(&mut stdout, &to_extension(w.id, &reply))?;
                }
            }
            Ok(Event::Closed) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                // つなぎが閉じた。承認を待っているペアリングの要求は、終わる前に取り消す（#277）。
                if let Some(w) = waiting.take() {
                    if let Some(cancel) =
                        pair_cancel_after_approval(&w.request, w.service_id, false)
                    {
                        let _ = agent.exchange(&cancel);
                    }
                }
                return Ok(());
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        poll(&mut agent, &mut tracker, &mut stdout)?;
    }
}

enum Event {
    /// 拡張からのメッセージ。
    Message(Vec<u8>),
    /// 拡張がつなぎを閉じた（標準入力が閉じた）か、枠が壊れた。
    Closed,
    /// 承認ヘルパーが終わった。
    Approver(Result<HelperOutcome, String>),
}

/// 承認ヘルパーの結果を待っている要求。
struct Waiting {
    /// 拡張の要求の ID。
    id: u64,
    /// サービスに送った行（署名を付けて送り直す）。
    line: Vec<u8>,
    challenge: ReplyChallenge,
    /// 承認を待っている要求（取り消しを決めるのに使う）。
    request: ExtensionRequest,
    /// サービスへの要求の ID（取り消しの行にも同じ ID を使う）。
    service_id: u64,
}

enum Handled {
    Reply(Value),
    Waiting(Waiting),
}

/// 状態を照会し、変わっていれば拡張に知らせる。照会に失敗したら終わる（拡張はつなぎが切れてロックする）。
fn poll(agent: &mut Agent, tracker: &mut StatusTracker, stdout: &mut File) -> Result<(), String> {
    let id = agent.id();
    let reply = agent.exchange(&agent_line(&ExtensionRequest::Status, id))?;
    let status = AgentStatus::from_reply(&reply)
        .ok_or("Windows サービスの状態を読めません（未登録など）")?;
    if let Some(ev) = tracker.observe(status) {
        send(stdout, &ev)?;
    }
    Ok(())
}

/// 拡張からの 1 つの要求を処理する。サービスが承認を求めたら、承認ヘルパーを別のスレッドで起動し、
/// 結果は `tx` に届ける（そのあいだも照会を続ける）。`busy` なら、ほかの解錠を受け付けない。
fn handle(
    agent: &mut Agent,
    dir: &Path,
    body: &[u8],
    busy: bool,
    tx: &mpsc::Sender<Event>,
) -> Result<Option<Handled>, String> {
    let (id, req) = match parse_request(body) {
        Ok(r) => r,
        Err(m) => {
            return Ok(Some(Handled::Reply(error_message(
                request_id(body),
                "bad_request",
                &m,
            ))));
        }
    };
    if busy && matches!(req, ExtensionRequest::Unlock { .. }) {
        return Ok(Some(Handled::Reply(error_message(
            id,
            "busy",
            "ほかのロック解除の承認を待っています",
        ))));
    }
    let service_id = agent.id();
    let line = agent_line(&req, service_id);
    let reply = agent.exchange(&line)?;
    let Some(challenge) = challenge_in_reply(&reply) else {
        return Ok(Some(Handled::Reply(to_extension(id, &reply))));
    };
    // 承認ヘルパーを待っているあいだに別の承認が返ったら（要求の種類によらず）断る。待っている解錠を上書きしない
    if busy {
        return Ok(Some(Handled::Reply(error_message(
            id,
            "busy",
            "ほかのロック解除の承認を待っています",
        ))));
    }
    // サービスが承認を求めた：承認ヘルパーの署名を付けて送り直す（ブリッジと CLI の役目をまとめて持つ）
    let dir = dir.to_path_buf();
    let for_thread = challenge.clone();
    let tx = tx.clone();
    let spawned = thread::Builder::new()
        .name("serk-native-host-approver".into())
        .spawn(move || {
            let _ = tx.send(Event::Approver(run_approver(&dir, &for_thread)));
        });
    if let Err(e) = spawned {
        let out = reply_with_outcome(&challenge, Err(format!("承認ヘルパーを待てません: {e}")));
        return Ok(Some(Handled::Reply(to_extension(id, &out))));
    }
    Ok(Some(Handled::Waiting(Waiting {
        id,
        line,
        challenge,
        request: req,
        service_id,
    })))
}

fn send(stdout: &mut File, v: &Value) -> Result<(), String> {
    let out = encode_message(v)?;
    stdout
        .write_all(&out)
        .and_then(|()| stdout.flush())
        .map_err(|e| format!("拡張機能に書けません: {e}"))
}
