//! `serk-win-agent.exe` の本体：Named Pipe で待ち受け、接続ごとのスレッドでリクエストを処理する。

use std::fs::File;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use windows::Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize};
use zeroize::Zeroizing;

use super::pipe::{accept, client_is_user, hold_name};
use super::platform::{POLICY_FILE, WinPlatform, default_data_dir, lock_data_dir};
use super::sys::{SecurityDescriptor, TokenUserBuf, current_user, hresult_hex};
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::pipe::{pipe_name_for_sid, pipe_sddl};
use crate::policy::PolicyConfig;
use crate::protocol::{MAX_LINE_BYTES, too_long_response};
use crate::service::{ConnectionInfo, Control, Service};

const USAGE: &str =
    "使い方: serk-win-agent.exe [--pipe <name>] [--data-dir <dir>] [--hello-key-name <name>]";

const SERVICE_USAGE: &str = "使い方:
  serk-win-agent.exe service run         サービスの本体（SCM が起動します）
  serk-win-agent.exe enroll [--recreate] [--setup] [--policy <path>]
                                         承認の鍵を作って登録する（自分のアカウントで、管理者として）
  serk-win-agent.exe installer prepare   インストーラー（MSI）がファイルを置く前に、フォルダを用意して確認する";

#[cfg(feature = "dev-tools")]
const DEV_SERVICE_USAGE: &str = "開発用（dev-tools）:
  serk-win-agent.exe service install     サービスを登録して起動する（管理者として）
  serk-win-agent.exe service uninstall   サービスを止めて削除する（管理者として）";

/// 新しいパイプのインスタンスを作れないことが、これだけ続いたら終了する。
const MAX_ACCEPT_FAILURES: u32 = 50;

pub fn main() -> ExitCode {
    // WinRT のファクトリーのキャッシュが、ほかの部品の MTA の解体で無効にならないように（sys::keep_mta）。
    // enroll・selftest も Windows Hello の部品を使う
    super::sys::keep_mta();
    // サービスモード（ADR 0011）：SCM が `serk-win-agent.exe service run` で起動する
    let all: Vec<String> = std::env::args().skip(1).collect();
    match all.first().map(String::as_str) {
        Some("enroll") => return super::enroll::main(&all[1..]),
        Some("installer") => return super::installer::main(&all[1..]),
        #[cfg(feature = "dev-tools")]
        Some("selftest") => return super::selftest::main(&all[1..]),
        _ => {}
    }
    let mut args = std::env::args().skip(1);
    if args.next().as_deref() == Some("service") {
        return match (args.next().as_deref(), args.next()) {
            (Some("run"), None) => super::service_host::run(),
            #[cfg(feature = "dev-tools")]
            (Some("install"), None) => super::service_admin::install(),
            #[cfg(feature = "dev-tools")]
            (Some("uninstall"), None) => super::service_admin::uninstall(),
            _ => {
                eprintln!("{SERVICE_USAGE}");
                #[cfg(feature = "dev-tools")]
                eprintln!("{DEV_SERVICE_USAGE}");
                ExitCode::from(2)
            }
        };
    }
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serk-win-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    pipe: Option<String>,
    data_dir: Option<PathBuf>,
    /// 解錠に使う Windows Hello の鍵の名前。実機の確かめで普段使いの鍵と分けるときだけ渡す。
    hello_key_name: Option<String>,
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        pipe: None,
        data_dir: None,
        hello_key_name: None,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => args.pipe = Some(it.next().ok_or("--pipe には値が必要です")?),
            "--data-dir" => {
                args.data_dir = Some(PathBuf::from(
                    it.next().ok_or("--data-dir には値が必要です")?,
                ))
            }
            "--hello-key-name" => {
                let name = it.next().ok_or("--hello-key-name には値が必要です")?;
                if !crate::pipe::is_hello_key_name(&name) {
                    return Err(
                        "--hello-key-name は serk-win-agent- で始まり、英数字と - _ . だけの 64 文字以内にしてください"
                            .into(),
                    );
                }
                args.hello_key_name = Some(name);
            }
            "-h" | "--help" => return Err(USAGE.into()),
            _ => return Err(format!("不明な引数です\n{USAGE}")),
        }
    }
    Ok(args)
}

/// WinRT をマルチスレッドアパートメントで初期化する（接続ごとのスレッドでも呼ぶ）。
fn init_winrt() -> Result<(), String> {
    // SAFETY: スレッドごとに 1 回呼ぶ。既に初期化済みならエラーを返すだけ
    unsafe { RoInitialize(RO_INIT_MULTITHREADED) }
        .map_err(|e| format!("RoInitialize: {}", hresult_hex(&e)))
}

/// ポリシーを読み、解釈した値と、MAC の対象にするファイルの中身（無ければ `None`）を返す。
/// ファイルが無ければ既定値。解釈できなければ起動しない（緩いポリシーで動かさない）。
/// MAC が合うかは解錠のときに確かめ、合わなければ安全側（全 Vault を都度承認）で動く。
fn load_policy(data_dir: &std::path::Path) -> Result<(PolicyConfig, Option<Vec<u8>>), String> {
    let path = data_dir.join(POLICY_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => PolicyConfig::from_json(&bytes)
            .map(|p| (p, Some(bytes)))
            .map_err(|e| format!("{POLICY_FILE}: {e}")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok((PolicyConfig::default(), None)),
        Err(e) => Err(format!("read {POLICY_FILE}: {e}")),
    }
}

fn run() -> Result<(), String> {
    let args = parse_args()?;
    init_winrt()?;
    let me = current_user()?;
    let sid = me.sid_string()?;
    let data_dir = match args.data_dir {
        Some(d) => d,
        None => default_data_dir()?,
    };
    // 同じデータのフォルダで 2 つ目のエージェントを動かさない（プロセスが終わるまで持つ）
    let _data_lock = lock_data_dir(&data_dir)?;
    let (policy, policy_bytes) = load_policy(&data_dir)?;
    let name = args.pipe.unwrap_or_else(|| pipe_name_for_sid(&sid));
    if !crate::pipe::is_local_pipe_name(&name) {
        return Err(
            "--pipe にはローカルの Named Pipe の名前（\\\\.\\pipe\\<名前>）を渡してください".into(),
        );
    }
    let sddl = pipe_sddl(&sid).ok_or("SID の形が想定と違います")?;
    let sd = SecurityDescriptor::from_sddl(&sddl)?;

    eprintln!(
        "serk-win-agent {}: pid={} pipe={name} unlock_method={} unlock_timeout={}s",
        env!("CARGO_PKG_VERSION"),
        std::process::id(),
        policy.unlock_method.as_str(),
        policy.unlock_timeout.as_secs(),
    );
    let key_name = args
        .hello_key_name
        .unwrap_or_else(|| super::hello::KEY_NAME.to_string());
    let platform = WinPlatform::new(data_dir, policy.unlock_method, sid, key_name);
    let service = Arc::new(Service::new(policy, policy_bytes, platform));
    let me = Arc::new(me);

    // 解錠の期限を過ぎたら、リクエストが来なくてもロックしてゼロ化する
    {
        let service = Arc::clone(&service);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(1));
                if service.tick() {
                    eprintln!("serk-win-agent: ロック解除の期限を過ぎたのでロックしました");
                }
            }
        });
    }

    // パイプの名前を、エージェントが終わるまで自分の接続で押さえる（接続を渡してから次のインスタンスを
    // 作るまでのあいだに名前が空き、別のプロセスに取られないため）。同名のパイプが既にあれば、ここで止まる
    // 押さえるまでに先につながったクライアント（再起動を待っていたブリッジなど）は、そのまま処理する
    let (_holder, early) = hold_name(&name, &sd).map_err(|e| {
        format!("{e}（同名のパイプが既にあるなら、別の user モードのエージェントが動いている可能性があります）")
    })?;
    let mut early = early.into_iter();
    let mut failures = 0u32;
    loop {
        let accepted = match early.next() {
            Some(c) => Ok(c),
            None => accept(&name, &sd, false),
        };
        let (pipe, client_pid) = match accepted {
            Ok(c) => c,
            Err(e) => {
                failures += 1;
                eprintln!("serk-win-agent: {e}");
                if failures >= MAX_ACCEPT_FAILURES {
                    service.wipe();
                    return Err("パイプのインスタンスを作れない状態が続いたので終了します".into());
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        failures = 0;
        let service = Arc::clone(&service);
        let me = Arc::clone(&me);
        thread::spawn(move || {
            let _ = init_winrt();
            if let Err(e) = serve(pipe, client_pid, &service, &me) {
                eprintln!("serk-win-agent: 接続（pid {client_pid}）: {e}");
            }
        });
    }
}

/// 1 本の接続を処理する。行ごとにリクエストを読み、応答を 1 行返す。
fn serve(
    pipe: File,
    client_pid: u32,
    service: &Service<WinPlatform>,
    me: &TokenUserBuf,
) -> io::Result<()> {
    let mut writer = pipe.try_clone()?;
    // 読み進めた領域と破棄時にゼロ化する読み取りバッファ（BufReader は読んだ鍵を残す）
    let mut reader = ZeroizingReader::new(pipe);
    // 行のバッファは、伸ばすときに古い領域をゼロ化する（`read_bounded_line`）。
    // 途中の読み書きのエラーで抜けたときも、破棄時にゼロ化する
    let mut line = Zeroizing::new(Vec::new());
    let conn = ConnectionInfo {
        pipe_client_pid: client_pid,
    };
    let mut verified = false;
    loop {
        let kind = read_bounded_line(&mut reader, MAX_LINE_BYTES, &mut line)?;
        if kind == LineRead::Eof {
            return Ok(());
        }
        // パイプの相手のトークンのユーザーを確かめる（偽装は 1 度読んだあとでないとできない）
        if !verified {
            match client_is_user(reader.get_ref(), me) {
                Ok(true) => verified = true,
                Ok(false) => {
                    eprintln!(
                        "serk-win-agent: 別のユーザーからの接続（pid {client_pid}）を拒否しました"
                    );
                    zero_and_clear(&mut line);
                    return Ok(());
                }
                Err(e) => {
                    eprintln!(
                        "serk-win-agent: 接続（pid {client_pid}）の相手を確認できません: {e}"
                    );
                    zero_and_clear(&mut line);
                    return Ok(());
                }
            }
        }
        let (resp, control) = if kind == LineRead::TooLong {
            (too_long_response(), Control::Continue)
        } else {
            service.handle_line(&line, &conn)
        };
        zero_and_clear(&mut line);
        let out = resp.to_line();
        drop(resp);
        writer.write_all(&out)?;
        writer.flush()?;
        drop(out);
        if control == Control::Shutdown {
            eprintln!("serk-win-agent: 終了の要求（pid {client_pid}）を受けたので終了します");
            service.wipe();
            std::process::exit(0);
        }
    }
}
