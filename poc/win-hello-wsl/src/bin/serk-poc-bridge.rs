//! WSL2 interop ブリッジの PoC。
//!
//! stdin の各行（NDJSON のリクエスト）を Named Pipe に送り、応答の 1 行を stdout に返す。
//! stdin が閉じたら終了する。1 リクエストでも、複数行のストリームでも使える。
//!
//! 使い方：
//! - `echo '{"cmd":"ping"}' | serk-poc-bridge.exe [--pipe <name>]`
//! - `serk-poc-bridge.exe --bench <N>`：1 本の接続で ping を N 回往復させ、パイプ区間の往復時間を出す
//! - `serk-poc-bridge.exe --show-sddl`：接続したパイプの所有者と DACL を SDDL で出す（診断用）

#[cfg(not(windows))]
fn main() {
    eprintln!("serk-poc-bridge は Windows 専用です（x86_64-pc-windows-gnu でビルドしてください）");
    std::process::exit(2);
}

#[cfg(windows)]
fn main() {
    std::process::exit(bridge::run());
}

#[cfg(windows)]
mod bridge {
    use std::fs::{File, OpenOptions};
    use std::io::{self, BufReader, Write};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::time::{Duration, Instant};

    use serk_poc_win_hello_wsl::pipe::pipe_name_for_sid;
    use serk_poc_win_hello_wsl::protocol::{
        LineRead, MAX_LINE_BYTES, read_bounded_line, too_long_response,
    };
    use serk_poc_win_hello_wsl::stats::summarize;
    use serk_poc_win_hello_wsl::win;
    use windows::Win32::Storage::FileSystem::{SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT};
    use windows::Win32::System::Pipes::WaitNamedPipeW;
    use windows::core::HSTRING;

    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;

    pub fn run() -> i32 {
        match inner() {
            Ok(()) => 0,
            Err((code, msg)) => {
                eprintln!("serk-poc-bridge: {msg}");
                code
            }
        }
    }

    fn inner() -> Result<(), (i32, String)> {
        let args: Vec<String> = std::env::args().collect();
        let opt = |flag: &str| {
            args.iter()
                .position(|a| a == flag)
                .and_then(|i| args.get(i + 1).cloned())
        };
        let name = match opt("--pipe") {
            Some(n) => n,
            None => pipe_name_for_sid(&win::current_user_sid_string().map_err(|e| (1, e))?),
        };
        let pipe = connect(&name)?;

        // パイプの所有者が自分であることを確かめる（別ユーザーが先に同名パイプを作る乗っ取りを防ぐ）
        match win::pipe_owner_is_current_user(pipe.as_raw_handle()) {
            Ok(true) => {}
            Ok(false) => return Err((4, "pipe owner is not the current user; refusing".into())),
            Err(e) => return Err((4, format!("cannot verify pipe owner: {e}"))),
        }

        if args.iter().any(|a| a == "--show-sddl") {
            let sddl = win::pipe_security_sddl(pipe.as_raw_handle()).map_err(|e| (1, e))?;
            println!("{sddl}");
            return Ok(());
        }
        if let Some(n) = opt("--bench") {
            let n: usize = n
                .parse()
                .map_err(|_| (2, "--bench needs a number".to_string()))?;
            return bench(pipe, n);
        }
        relay(pipe)
    }

    fn connect(name: &str) -> Result<File, (i32, String)> {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            // SECURITY_IDENTIFICATION：サーバーにはクライアントの識別だけを許し、なりすまし（impersonation）させない
            let r = OpenOptions::new()
                .read(true)
                .write(true)
                .security_qos_flags(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0)
                .open(name);
            match r {
                Ok(f) => return Ok(f),
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline =>
                unsafe {
                    let _ = WaitNamedPipeW(&HSTRING::from(name), 1000);
                },
                Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => {
                    return Err((3, format!("agent is not running ({name})")));
                }
                Err(e) => return Err((1, format!("open {name}: {e}"))),
            }
        }
    }

    /// エージェントの応答を 1 行読む。上限を超える応答は対応がずれるので、接続ごと諦める。
    fn read_reply(reader: &mut BufReader<File>, buf: &mut Vec<u8>) -> Result<(), (i32, String)> {
        match read_bounded_line(reader, MAX_LINE_BYTES, buf)
            .map_err(|e| (1, format!("read from pipe: {e}")))?
        {
            LineRead::Line => Ok(()),
            LineRead::Eof => Err((1, "agent closed the connection".into())),
            LineRead::TooLong => Err((1, "reply from agent is too long".into())),
        }
    }

    fn relay(pipe: File) -> Result<(), (i32, String)> {
        let mut writer = pipe.try_clone().map_err(|e| (1, e.to_string()))?;
        let mut reader = BufReader::new(pipe);
        let mut stdin = io::stdin().lock();
        let mut stdout = io::stdout().lock();
        let mut line = Vec::new();
        let mut reply = Vec::new();
        loop {
            // stdin も上限つきで読む。超えた行はエージェントに送らず、ここで bad_request を返す
            let kind = read_bounded_line(&mut stdin, MAX_LINE_BYTES, &mut line)
                .map_err(|e| (1, format!("read stdin: {e}")))?;
            let out: &[u8] = match kind {
                LineRead::Eof => return Ok(()),
                LineRead::TooLong => {
                    reply = too_long_response().to_line().into_bytes();
                    &reply
                }
                LineRead::Line => {
                    if line.iter().all(u8::is_ascii_whitespace) {
                        continue;
                    }
                    line.push(b'\n');
                    writer
                        .write_all(&line)
                        .and_then(|_| writer.flush())
                        .map_err(|e| (1, format!("write to pipe: {e}")))?;
                    read_reply(&mut reader, &mut reply)?;
                    reply.push(b'\n');
                    &reply
                }
            };
            stdout
                .write_all(out)
                .and_then(|_| stdout.flush())
                .map_err(|e| (1, format!("write stdout: {e}")))?;
        }
    }

    fn bench(pipe: File, n: usize) -> Result<(), (i32, String)> {
        let mut writer = pipe.try_clone().map_err(|e| (1, e.to_string()))?;
        let mut reader = BufReader::new(pipe);
        let mut reply = Vec::new();
        let mut samples = Vec::with_capacity(n);
        for i in 0..n {
            let t = Instant::now();
            writer
                .write_all(format!("{{\"id\":{i},\"cmd\":\"ping\"}}\n").as_bytes())
                .and_then(|_| writer.flush())
                .map_err(|e| (1, format!("write to pipe: {e}")))?;
            read_reply(&mut reader, &mut reply)?;
            samples.push(t.elapsed());
        }
        let s = summarize(&samples).ok_or((2, "--bench needs at least 1".to_string()))?;
        println!(
            "{{\"bench\":\"pipe_roundtrip\",\"count\":{},\"min_us\":{:.1},\"median_us\":{:.1},\"max_us\":{:.1}}}",
            s.count, s.min_us, s.median_us, s.max_us
        );
        Ok(())
    }
}
