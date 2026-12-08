//! Windows 側常駐エージェントの PoC。
//!
//! 現在ユーザーだけが開ける Named Pipe で待ち受け、NDJSON のリクエストに答える。
//!
//! 使い方：`serk-poc-agent.exe [--pipe <name>]`

#[cfg(not(windows))]
fn main() {
    eprintln!("serk-poc-agent は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    if let Err(e) = agent::run() {
        eprintln!("serk-poc-agent: {e}");
        std::process::exit(1);
    }
}

#[cfg(windows)]
mod agent {
    use std::io::{BufReader, Write};
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;
    use serk_poc_win_hello_wsl::pipe::{pipe_name_for_sid, pipe_sddl};
    use serk_poc_win_hello_wsl::protocol::{
        Command, LineRead, MAX_LINE_BYTES, Response, parse_request_bytes, read_bounded_line,
        too_long_response,
    };
    use serk_poc_win_hello_wsl::win;

    pub fn run() -> Result<(), String> {
        // WinRT をマルチスレッドアパートメントで初期化する（接続ごとのスレッドからも使うため）
        unsafe {
            windows::Win32::System::WinRT::RoInitialize(
                windows::Win32::System::WinRT::RO_INIT_MULTITHREADED,
            )
            .map_err(|e| format!("RoInitialize: {}", win::hresult_hex(&e)))?;
        }
        let sid = win::current_user_sid_string()?;
        let args: Vec<String> = std::env::args().collect();
        let name = match args.iter().position(|a| a == "--pipe") {
            Some(i) => args.get(i + 1).cloned().ok_or("--pipe needs a value")?,
            None => pipe_name_for_sid(&sid),
        };
        let sddl = pipe_sddl(&sid).ok_or("unexpected SID format")?;
        let sd = win::SecurityDescriptor::from_sddl(&sddl)?;

        eprintln!(
            "serk-poc-agent: pid={} starting on {name}",
            std::process::id()
        );
        let mut first = true;
        loop {
            let (pipe, client_pid) = win::accept_pipe(&name, &sd, first).map_err(|e| {
                if first {
                    format!("{e} (同名のパイプが既にある：別のエージェントが動いている可能性)")
                } else {
                    e
                }
            })?;
            first = false;
            std::thread::spawn(move || {
                if let Err(e) = serve(pipe, client_pid) {
                    eprintln!("serk-poc-agent: connection from pid {client_pid}: {e}");
                }
            });
        }
    }

    fn serve(pipe: std::fs::File, client_pid: u32) -> std::io::Result<()> {
        // 接続ごとのスレッドでも WinRT を使う
        unsafe {
            let _ = windows::Win32::System::WinRT::RoInitialize(
                windows::Win32::System::WinRT::RO_INIT_MULTITHREADED,
            );
        }
        let mut writer = pipe.try_clone()?;
        let mut reader = BufReader::new(pipe);
        let mut line = Vec::new();
        loop {
            // 上限を超えた行は改行まで読み捨て、その行には bad_request を 1 回だけ返す
            let (resp, shutdown) = match read_bounded_line(&mut reader, MAX_LINE_BYTES, &mut line)?
            {
                LineRead::Eof => return Ok(()),
                LineRead::TooLong => (too_long_response(), false),
                LineRead::Line => handle(&line, client_pid),
            };
            writer.write_all(resp.to_line().as_bytes())?;
            writer.flush()?;
            if shutdown {
                eprintln!("serk-poc-agent: shutdown requested by pid {client_pid}");
                std::process::exit(0);
            }
        }
    }

    fn now_ms() -> u128 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0)
    }

    fn handle(line: &[u8], client_pid: u32) -> (Response, bool) {
        let req = match parse_request_bytes(line) {
            Ok(r) => r,
            Err(resp) => return (resp, false),
        };
        let id = req.id;
        match req.command {
            Command::Ping => (
                Response::ok(
                    id,
                    json!({
                        "pong": true,
                        "agent_pid": std::process::id(),
                        // パイプの相手（WSL から使うときは Windows 側のブリッジ）の PID。
                        // WSL 側で要求を出したプロセスの PID ではない
                        "pipe_client_pid": client_pid,
                        "time_unix_ms": now_ms(),
                    }),
                ),
                false,
            ),
            Command::HelloCheck => (Response::ok(id, win::hello_check()), false),
            Command::HelloVerify { mode, message } => {
                let msg = message.unwrap_or_else(|| "serk PoC: Windows Hello で本人確認".into());
                match win::hello_verify(mode, &msg) {
                    Ok(v) => (Response::ok(id, v), false),
                    Err((code, m)) => (Response::err(id, code, m), false),
                }
            }
            Command::KeyDelete => match win::key_delete() {
                Ok(v) => (Response::ok(id, v), false),
                Err((code, m)) => (Response::err(id, code, m), false),
            },
            Command::Shutdown => (
                Response::ok(
                    id,
                    json!({"shutting_down": true, "agent_pid": std::process::id()}),
                ),
                true,
            ),
        }
    }
}
