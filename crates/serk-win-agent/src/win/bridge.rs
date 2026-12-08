//! `serk-wsl-bridge.exe` の本体：stdin の各行をエージェントの Named Pipe に送り、応答の 1 行を stdout に返す。
//!
//! stdin が閉じるまで、1 本の接続で何行でも流せる（1 回の CLI の実行で 1 本だけ起動して使い回す）。

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::process::ExitCode;

use super::pipe::{connect, owner_is_current_user, security_sddl};
use super::sys::current_user_sid_string;
use crate::pipe::pipe_name_for_sid;
use crate::protocol::{
    ErrorCode, LineRead, MAX_LINE_BYTES, Response, read_bounded_line, too_long_response,
    zero_and_clear,
};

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
    relay(pipe)
}

fn relay(pipe: File) -> Result<(), (u8, String)> {
    let mut writer = pipe.try_clone().map_err(|e| (1, e.to_string()))?;
    let mut reader = BufReader::new(pipe);
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    // 鍵を含み得るので、再確保しないよう上限ぶんを先に確保し、使ったらゼロ化する
    let mut line = Vec::with_capacity(MAX_LINE_BYTES + 1);
    let mut reply = Vec::with_capacity(MAX_LINE_BYTES + 1);
    let result = (|| loop {
        // stdin も上限つきで読む。超えた行はエージェントに送らず、ここで bad_request を返す
        let kind = read_bounded_line(&mut stdin, MAX_LINE_BYTES, &mut line)
            .map_err(|e| (1, format!("stdin を読めません: {e}")))?;
        match kind {
            LineRead::Eof => return Ok(()),
            LineRead::TooLong => {
                let out = too_long_response().to_line();
                write_out(&mut stdout, &out)?;
            }
            LineRead::Line => {
                if line.iter().all(u8::is_ascii_whitespace) {
                    continue;
                }
                line.push(b'\n');
                writer
                    .write_all(&line)
                    .and_then(|_| writer.flush())
                    .map_err(|e| (1, format!("パイプに書けません: {e}")))?;
                zero_and_clear(&mut line);
                match read_bounded_line(&mut reader, MAX_LINE_BYTES, &mut reply)
                    .map_err(|e| (1, format!("パイプを読めません: {e}")))?
                {
                    LineRead::Line => {
                        reply.push(b'\n');
                        write_out(&mut stdout, &reply)?;
                        zero_and_clear(&mut reply);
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
                        write_out(&mut stdout, &out)?;
                        return Err((1, "エージェントの応答が上限を超えました".to_string()));
                    }
                }
            }
        }
    })();
    zero_and_clear(&mut line);
    zero_and_clear(&mut reply);
    result
}

fn write_out(stdout: &mut io::StdoutLock<'_>, bytes: &[u8]) -> Result<(), (u8, String)> {
    stdout
        .write_all(bytes)
        .and_then(|_| stdout.flush())
        .map_err(|e| (1, format!("stdout に書けません: {e}")))
}
