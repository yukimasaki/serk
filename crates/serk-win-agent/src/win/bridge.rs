//! `serk-wsl-bridge.exe` の本体：stdin の各行をエージェントの Named Pipe に送り、応答の 1 行を stdout に返す。
//!
//! stdin が閉じるまで、1 本の接続で何行でも流せる（1 回の CLI の実行で 1 本だけ起動して使い回す）。
//!
//! 行には鍵や平文が載るので、`std::io::stdin()`／`stdout()` の内部バッファ（読み終えたデータを
//! 残す）を通さず、標準入出力のハンドルを直接読み書きする。読み取りは、読み進めた領域を
//! ゼロ化するバッファ（[`ZeroizingReader`]）で行い、行のバッファも使い終えたらゼロ化する。

use std::fs::File;
use std::io::{self, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::process::ExitCode;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
use zeroize::Zeroizing;

use super::pipe::{connect, owner_is_current_user, security_sddl};
use super::sys::current_user_sid_string;
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::pipe::pipe_name_for_sid;
use crate::protocol::{ErrorCode, MAX_LINE_BYTES, Response, too_long_response};

const USAGE: &str = "使い方: serk-wsl-bridge.exe [--pipe <name>] [--show-sddl]";

pub fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            eprintln!("serk-wsl-bridge: {msg}");
            ExitCode::from(code)
        }
    }
}

fn run() -> Result<(), (u8, String)> {
    let mut pipe_name = None;
    let mut show_sddl = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => {
                pipe_name = Some(
                    it.next()
                        .ok_or((2, "--pipe には値が要ります".to_string()))?,
                )
            }
            "--show-sddl" => show_sddl = true,
            "-h" | "--help" => return Err((2, USAGE.into())),
            _ => return Err((2, format!("不明な引数です\n{USAGE}"))),
        }
    }
    let name = match pipe_name {
        Some(n) => n,
        None => pipe_name_for_sid(&current_user_sid_string().map_err(|e| (1, e))?),
    };
    let pipe = connect(&name)
        .map_err(|e| (1, e))?
        .ok_or_else(|| (3, format!("エージェントが動いていません（{name}）")))?;

    // パイプの所有者が自分であることを確かめる（先に同名のパイプを作ったプロセスに、
    // 承認の要求や鍵を送らないため）
    match owner_is_current_user(&pipe) {
        Ok(true) => {}
        Ok(false) => {
            return Err((
                4,
                "パイプの所有者が現在のユーザーではないので、何も送らずに終了します".into(),
            ));
        }
        Err(e) => return Err((4, format!("パイプの所有者を確かめられません: {e}"))),
    }

    if show_sddl {
        println!("{}", security_sddl(&pipe).map_err(|e| (1, e))?);
        return Ok(());
    }
    allow_agent_foreground(&pipe);
    relay(pipe)
}

/// エージェント（パイプのサーバー）が、確認のウィンドウを前面に出せるようにする。
///
/// このブリッジが前面に出る権利を持っていれば（前面のプロセスから起動されたなど）、
/// それをエージェントに分ける。持っていなければ `AllowSetForegroundWindow` が失敗するだけで、
/// エージェントは確認のウィンドウを最前面に置いてタスクバーで知らせる。所有者が自分だと
/// 確かめたパイプの相手にだけ渡す。
fn allow_agent_foreground(pipe: &File) {
    let mut pid = 0u32;
    // SAFETY: pipe は開いている Named Pipe のクライアント側のハンドル
    unsafe {
        let h = HANDLE(pipe.as_raw_handle());
        if GetNamedPipeServerProcessId(h, &mut pid).is_ok() && pid != 0 {
            let _ = AllowSetForegroundWindow(pid);
        }
    }
}

/// 標準入出力のハンドルを、閉じずに `File` として使う（バッファを通さずに読み書きするため）。
fn std_handle<T: AsRawHandle>(h: &T) -> ManuallyDrop<File> {
    // SAFETY: プロセスの標準入出力のハンドルで、このプロセスが終わるまで生きている。
    // ManuallyDrop なので、ここでは閉じない
    ManuallyDrop::new(unsafe { File::from_raw_handle(h.as_raw_handle()) })
}

fn relay(pipe: File) -> Result<(), (u8, String)> {
    let mut writer = pipe.try_clone().map_err(|e| (1, e.to_string()))?;
    let mut reader = ZeroizingReader::new(pipe);
    let stdin_file = std_handle(&io::stdin());
    let mut stdin = ZeroizingReader::new(&*stdin_file);
    let mut stdout = std_handle(&io::stdout());
    // 行のバッファは、伸ばすときに古い領域をゼロ化する（`read_bounded_line`）。破棄時にもゼロ化する。
    // 改行は、確保し直さないよう行に足さずに別に書く
    let mut line = Zeroizing::new(Vec::new());
    let mut reply = Zeroizing::new(Vec::new());
    loop {
        // stdin も上限つきで読む。超えた行はエージェントに送らず、ここで bad_request を返す
        let kind = read_bounded_line(&mut stdin, MAX_LINE_BYTES, &mut line)
            .map_err(|e| (1, format!("stdin を読めません: {e}")))?;
        match kind {
            LineRead::Eof => return Ok(()),
            LineRead::TooLong => {
                let out = too_long_response().to_line();
                write_out(&mut stdout, &out, false)?;
            }
            LineRead::Line => {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                let sent = writer
                    .write_all(&line)
                    .and_then(|_| writer.write_all(b"\n"))
                    .and_then(|_| writer.flush());
                zero_and_clear(&mut line);
                sent.map_err(|e| (1, format!("パイプに書けません: {e}")))?;
                match read_bounded_line(&mut reader, MAX_LINE_BYTES, &mut reply)
                    .map_err(|e| (1, format!("パイプを読めません: {e}")))?
                {
                    LineRead::Line => {
                        let written = write_out(&mut stdout, &reply, true);
                        zero_and_clear(&mut reply);
                        written?;
                    }
                    LineRead::Eof => {
                        return Err((1, "エージェントが接続を閉じました".to_string()));
                    }
                    LineRead::TooLong => {
                        // 応答の対応がずれるので、エラーを 1 行返して終わる
                        let out = Response::err(
                            None,
                            ErrorCode::Internal,
                            "reply from agent is too long",
                        )
                        .to_line();
                        write_out(&mut stdout, &out, false)?;
                        return Err((1, "エージェントの応答が上限を超えました".to_string()));
                    }
                }
            }
        }
    }
}

/// `newline` なら、`bytes` のあとに改行を書く。
fn write_out(stdout: &mut File, bytes: &[u8], newline: bool) -> Result<(), (u8, String)> {
    stdout
        .write_all(bytes)
        .and_then(|_| {
            if newline {
                stdout.write_all(b"\n")
            } else {
                Ok(())
            }
        })
        .and_then(|_| stdout.flush())
        .map_err(|e| (1, format!("stdout に書けません: {e}")))
}
