//! `serk-wsl-bridge.exe` の本体：stdin の各行をエージェントの Named Pipe に送り、応答の 1 行を stdout に返す。
//!
//! stdin が閉じるまで、1 本の接続で何行でも流せる（1 回の CLI の実行で 1 本だけ起動して使い回す）。
//!
//! `--service`（サービスモード、ADR 0011 の 2）では、自分の置き場所がサービスの `ImagePath` のフォルダで
//! `%ProgramFiles%\serk` であることを確かめ、サービスのパイプを個別の権利で開き、所有者がサービスの SID で
//! あることを確かめてから中継する。応答が `approval_required` なら、同じフォルダの承認ヘルパー
//! （`serk-approver.exe`）を起動して承認の要求を渡し、ヘルパーの署名を応答に添えて返す
//! （[`crate::approver`]）。署名を付けて送り直すのは CLI。
//!
//! 行には鍵や平文が載るので、`std::io::stdin()`／`stdout()` の内部バッファ（読み終えたデータを
//! 残す）を通さず、標準入出力のハンドルを直接読み書きする。読み取りは、読み進めた領域を
//! ゼロ化するバッファ（[`ZeroizingReader`]）で行い、行のバッファも使い終えたらゼロ化する。

use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::Win32::System::Pipes::GetNamedPipeServerProcessId;
use windows::Win32::System::Threading::{CREATE_NO_WINDOW, TerminateProcess};
use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
use zeroize::Zeroizing;

use super::pipe::{
    connect, connect_service, owner_is_current_user, owner_is_service, security_sddl,
};
use super::scm::verify_bridge_location;
use super::sys::{OwnedHandle, current_user_sid_string, lookup_account_sid};
use crate::approver::{
    APPROVER_EXE, HelperOutcome, HelperReply, MAX_HELPER_LINE, PipeOwner, ReplyChallenge,
    approver_wait_limit, challenge_in_reply, reply_with_outcome,
};
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_NAME, SERVICE_PIPE_NAME, pipe_name_for_sid};
use crate::protocol::{ErrorCode, MAX_LINE_BYTES, Response, too_long_response};

const USAGE: &str = "使い方: serk-wsl-bridge.exe [--service | --pipe <name>] [--show-sddl]";

/// サービスモードで、ブリッジの置き場所（またはサービスの登録）を確かめられなかったときの終了コード。
const EXIT_LOCATION: u8 = 5;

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
    let mut service = false;
    let mut show_sddl = false;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--pipe" => {
                pipe_name = Some(
                    it.next()
                        .ok_or((2, "--pipe には値が必要です".to_string()))?,
                )
            }
            "--service" => service = true,
            "--show-sddl" => show_sddl = true,
            "-h" | "--help" => return Err((2, USAGE.into())),
            _ => return Err((2, format!("不明な引数です\n{USAGE}"))),
        }
    }
    if service {
        if pipe_name.is_some() {
            return Err((
                2,
                format!("--service と --pipe は一緒に使えません\n{USAGE}"),
            ));
        }
        return run_service(show_sddl);
    }
    let name = match pipe_name {
        Some(n) => n,
        None => pipe_name_for_sid(&current_user_sid_string().map_err(|e| (1, e))?),
    };
    let pipe = connect(&name).map_err(|e| (1, e))?.ok_or_else(|| {
        (
            3,
            format!("Windows サービスか user モードのエージェントが動いていません（{name}）"),
        )
    })?;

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
        Err(e) => return Err((4, format!("パイプの所有者を確認できません: {e}"))),
    }

    if show_sddl {
        println!("{}", security_sddl(&pipe).map_err(|e| (1, e))?);
        return Ok(());
    }
    allow_agent_foreground(&pipe);
    // 所有者がいまの利用者のパイプ（user モード）の応答では、承認ヘルパーを起動しない
    relay(pipe, PipeOwner::CurrentUser, None)
}

/// サービスモード（ADR 0011 の 2）：置き場所を確かめ、サービスのパイプを個別の権利で開き、所有者が
/// サービスの SID だと確かめてから中継する。どれかが通らなければ、何も送らずに終わる。
///
/// user モードのパイプには切り替えない（切り替えるかを決めるのは CLI で、サービスが `not_enrolled` を
/// 返したときだけ）。
fn run_service(show_sddl: bool) -> Result<(), (u8, String)> {
    let dir = verify_bridge_location().map_err(|e| (EXIT_LOCATION, e))?;
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT).map_err(|e| {
        (
            EXIT_LOCATION,
            format!("サービスのアカウントを引けません: {e}"),
        )
    })?;
    let pipe = connect_service().map_err(|e| (1, e))?.ok_or_else(|| {
        (
            3,
            format!("サービス（{SERVICE_NAME}）が動いていません（{SERVICE_PIPE_NAME}）"),
        )
    })?;
    match owner_is_service(&pipe, &service_sid) {
        Ok(true) => {}
        Ok(false) => {
            return Err((
                4,
                "パイプの所有者がサービス（NT SERVICE\\serk-agent）ではないので、何も送らずに終了します"
                    .into(),
            ));
        }
        Err(e) => return Err((4, format!("パイプの所有者を確認できません: {e}"))),
    }
    if show_sddl {
        println!("{}", security_sddl(&pipe).map_err(|e| (1, e))?);
        return Ok(());
    }
    // 所有者をサービスの SID と照合した接続だけ、確かめたフォルダの承認ヘルパーを起動する
    relay(pipe, PipeOwner::Service, Some(dir))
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
pub(crate) fn std_handle<T: AsRawHandle>(h: &T) -> ManuallyDrop<File> {
    // SAFETY: プロセスの標準入出力のハンドルで、このプロセスが終わるまで生きている。
    // ManuallyDrop なので、ここでは閉じない
    ManuallyDrop::new(unsafe { File::from_raw_handle(h.as_raw_handle()) })
}

/// `approver_dir` は、承認ヘルパーを起動するフォルダ（サービスモードで確かめたもの）。
fn relay(pipe: File, owner: PipeOwner, approver_dir: Option<PathBuf>) -> Result<(), (u8, String)> {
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
                        // サービスが承認を求めたら、承認ヘルパーの署名を添えた応答に差し替える
                        let approver = approver_dir.as_deref().filter(|_| owner.may_run_approver());
                        let challenge = approver.and_then(|dir| {
                            challenge_in_reply(&reply).map(|challenge| (dir, challenge))
                        });
                        let written = match challenge {
                            Some((dir, challenge)) => {
                                zero_and_clear(&mut reply);
                                let out =
                                    reply_with_outcome(&challenge, run_approver(dir, &challenge));
                                write_out(&mut stdout, &out, false)
                            }
                            None => write_out(&mut stdout, &reply, true),
                        };
                        zero_and_clear(&mut reply);
                        written?;
                    }
                    LineRead::Eof => {
                        return Err((1, "応答の前に接続が閉じられました".to_string()));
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
                        return Err((1, "応答の長さが上限を超えました".to_string()));
                    }
                }
            }
        }
    }
}

/// 承認ヘルパーが応答しないときに止めるまでの、要求の期限に足す余裕。
const APPROVER_GRACE: Duration = Duration::from_secs(30);

/// `dir`（サービスモードで確かめたブリッジのフォルダ）の承認ヘルパーを起動し、承認の要求を渡して
/// 結果を受け取る。
///
/// ヘルパーは確認のウィンドウを出すので、前面に出る権利を分ける（このブリッジが持っていれば）。
/// 要求の期限（120 秒で切り詰める）に [`APPROVER_GRACE`] を足しても終わらなければ、ヘルパーを止める。
/// 見張りを始められなければ、ヘルパーを止めて断る。
pub(crate) fn run_approver(
    dir: &Path,
    challenge: &ReplyChallenge,
) -> Result<HelperOutcome, String> {
    let exe = dir.join(APPROVER_EXE);
    let line = challenge.request.to_line()?;
    let mut child = Command::new(&exe)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW.0)
        .spawn()
        .map_err(|e| format!("{} を起動できません: {e}", exe.display()))?;
    // ブリッジが（強制終了を含めて）終わったら、ヘルパーも終わらせる。Job のハンドルを閉じると、
    // 中のプロセスが止まる。入れられなければ、ヘルパーを止めて断る
    let _job = match kill_on_close_job(&child) {
        Ok(job) => job,
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("ヘルパーを Job に入れられません: {e}"));
        }
    };
    // SAFETY: 起動したばかりの子プロセスの PID を渡すだけ
    unsafe {
        let _ = AllowSetForegroundWindow(child.id());
    }
    // 期限を過ぎても終わらなければ止める見張り
    let (done, wait_done) = mpsc::channel::<()>();
    let raw = child.as_raw_handle() as isize;
    let limit = approver_wait_limit(challenge.request.expires_in_secs, APPROVER_GRACE);
    let watchdog = thread::Builder::new()
        .name("serk-approver-watchdog".into())
        .spawn(move || {
            if let Err(mpsc::RecvTimeoutError::Timeout) = wait_done.recv_timeout(limit) {
                // SAFETY: 子プロセスのハンドルは、見張りを止めて join するまで Child が閉じない
                unsafe {
                    let _ = TerminateProcess(HANDLE(raw as *mut core::ffi::c_void), 1);
                }
            }
        });
    let watchdog = match watchdog {
        Ok(w) => w,
        Err(e) => {
            // 待つ長さを保証できないので、ヘルパーを止めて断る
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!("ヘルパーの見張りを始められません: {e}"));
        }
    };
    let result = (|| {
        let mut stdin = child.stdin.take().ok_or("ヘルパーの stdin がありません")?;
        stdin
            .write_all(&line)
            .and_then(|()| stdin.flush())
            .map_err(|e| format!("ヘルパーに書けません: {e}"))?;
        drop(stdin);
        let mut out = Vec::new();
        child
            .stdout
            .take()
            .ok_or("ヘルパーの stdout がありません")?
            .take(MAX_HELPER_LINE as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("ヘルパーを読めません: {e}"))?;
        if out.len() > MAX_HELPER_LINE {
            return Err("ヘルパーの出力が上限を超えました".to_string());
        }
        Ok(out)
    })();
    let status = child.wait();
    let _ = done.send(());
    let _ = watchdog.join();
    let out = result?;
    if out.is_empty() {
        return Err(match status {
            Ok(s) => format!("ヘルパーが結果を書かずに終わりました（{s}）"),
            Err(e) => format!("ヘルパーが結果を書かずに終わりました（{e}）"),
        });
    }
    HelperReply::parse(&out).map(|r| r.outcome)
}

/// 閉じたときに中のプロセスを止める Job を作り、`child` を入れる。
fn kill_on_close_job(child: &std::process::Child) -> Result<OwnedHandle, String> {
    // SAFETY: 名前なしの Job を作る。ハンドルは OwnedHandle が閉じる。info は呼び出しのあいだ生きている。
    // child のハンドルは Child が持っていて、この関数のあいだ閉じない
    unsafe {
        let job = OwnedHandle(
            CreateJobObjectW(None, windows::core::PCWSTR::null())
                .map_err(|e| super::sys::win_err("CreateJobObjectW", &e))?,
        );
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(
            job.0,
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const core::ffi::c_void,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .map_err(|e| super::sys::win_err("SetInformationJobObject", &e))?;
        AssignProcessToJobObject(job.0, HANDLE(child.as_raw_handle()))
            .map_err(|e| super::sys::win_err("AssignProcessToJobObject", &e))?;
        Ok(job)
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
