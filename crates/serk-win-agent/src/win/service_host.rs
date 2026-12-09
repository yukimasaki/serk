//! サービスモード（ADR 0011）の本体：`serk-win-agent.exe service run` を SCM が起動する。
//!
//! - 仮想アカウント `NT SERVICE\serk-agent` で動き、パイプ `\\.\pipe\serk-agent` を 1 つ作って待ち受ける
//!   （DACL は [`crate::pipe::service_pipe_sddl`]。所有者はサービスの SID になる）
//! - 接続ごとに、相手のトークンからユーザーの SID とセッション ID を取り、[`UserTable`] でその利用者の
//!   状態にだけ渡す。応答はプロトコル v2
//! - 起動のとき、`%ProgramData%\serk\` と `agent\` の所有者・DACL・リパースポイントを確かめ、通らなければ
//!   起動しない（理由はイベントログに書く。中身は消さない）。利用者のフォルダは、初めて接続してきたときに確かめる
//! - 止める（`STOP`・`SHUTDOWN`）ときは、全利用者の状態をロックしてゼロ化する。ログオフ（`SESSIONCHANGE` の
//!   `WTS_SESSION_LOGOFF`）では、そのセッションから接続してきた利用者をロックする

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};
use windows::Win32::System::IO::CancelSynchronousIo;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_SESSIONCHANGE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_SESSIONCHANGE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STOP_PENDING,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows::Win32::System::Threading::{GetCurrentThreadId, OpenThread, THREAD_TERMINATE};
use windows::core::{HSTRING, PCWSTR, PWSTR};
use zeroize::Zeroizing;

use super::pipe::{accept, client_identity, hold_name};
use super::service_platform::ServicePlatform;
use super::svcdir;
use super::sys::{SecurityDescriptor, current_user_sid_string, lookup_account_sid, win_err};
use crate::connwatch::{Cancel, ConnTable, Watched};
use crate::framing::{LineRead, ZeroizingReader, read_bounded_line, zero_and_clear};
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_NAME, SERVICE_PIPE_NAME, service_pipe_sddl};
use crate::policy::PolicyConfig;
use crate::protocol::{MAX_LINE_BYTES, SERVICE_PROTOCOL_VERSION, too_long_response};
use crate::service::{ConnectionInfo, Service};
use crate::svcdata::{
    ENROLLMENT_FILE, POLICY_FILE, POLICY_VERSION_FILE, parse_enrollment, parse_policy_version,
};
use crate::users::{Opener, UserTable};

const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;
/// サービスが自分のエラーで止まったときの終了コード（ERROR_GEN_FAILURE）。
const ERROR_GEN_FAILURE: u32 = 31;
/// `SERVICE_CONTROL_SESSIONCHANGE` の `WTS_SESSION_LOGOFF`。
const WTS_SESSION_LOGOFF: u32 = 6;
/// 止めるときに、接続のスレッドの終わりを待つ上限。過ぎたら、待たずにゼロ化して止まる。
const STOP_WAIT: Duration = Duration::from_secs(5);
/// 新しいパイプのインスタンスを作れないことが、これだけ続いたら止まる。
const MAX_ACCEPT_FAILURES: u32 = 50;
/// 同時に処理する接続の上限（識別の前から数える）。超えた接続は、何も読まずに閉じる。
const MAX_CONNECTIONS: usize = 64;
/// 接続してから最初の行が届くまでの期限。
const FIRST_LINE_TIMEOUT: Duration = Duration::from_secs(10);
/// 行と行のあいだの期限。承認の要求を受けてから、Windows Hello に応じて署名を送り直すまでの
/// あいだ（承認の要求の期限）を含める。
const IDLE_TIMEOUT: Duration = Duration::from_secs(crate::approval::APPROVAL_TTL.as_secs() + 60);

/// `SERVICE_CONTROL_SESSIONCHANGE` の `event_data`（`WTSSESSION_NOTIFICATION`）。
#[repr(C)]
struct WtsSessionNotification {
    cb_size: u32,
    session_id: u32,
}

static STOP: AtomicBool = AtomicBool::new(false);
/// 待ち受けのループが終わったか（止めるときに、接続を待っているあいだを起こし続ける）。
static SERVE_DONE: AtomicBool = AtomicBool::new(false);
static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static TABLE: OnceLock<Arc<UserTable<ServicePlatform>>> = OnceLock::new();
static CONNS: OnceLock<Arc<ConnTable<ThreadCancel>>> = OnceLock::new();

/// イベントログ（アプリケーション、ソース `serk-agent`）に 1 行書く。書けなくても止まらない。
fn log_event(kind: REPORT_EVENT_TYPE, message: &str) {
    let text = HSTRING::from(message);
    // SAFETY: 開いたイベントソースは閉じる。文字列は呼び出しのあいだ生きている
    unsafe {
        let Ok(h) = RegisterEventSourceW(PCWSTR::null(), &HSTRING::from(SERVICE_NAME)) else {
            return;
        };
        let strings = [PCWSTR(text.as_ptr())];
        let _ = ReportEventW(h, kind, 0, 1, None, 0, Some(&strings), None);
        let _ = DeregisterEventSource(h);
    }
}

/// `serk-win-agent.exe service run`：SCM に入口を渡す。サービスが止まるまで戻らない。
pub fn run() -> ExitCode {
    let mut name: Vec<u16> = SERVICE_NAME.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR::null(),
            lpServiceProc: None,
        },
    ];
    // SAFETY: table と name はディスパッチャが戻るまで生きている
    match unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "serk-win-agent: {}",
                win_err(
                    "StartServiceCtrlDispatcherW（service run は SCM から起動されたときだけ使います）",
                    &e
                )
            );
            ExitCode::FAILURE
        }
    }
}

fn set_status(state: SERVICE_STATUS_CURRENT_STATE, exit_code: u32, wait_hint_ms: u32) {
    let h = SERVICE_STATUS_HANDLE(STATUS_HANDLE.load(Ordering::SeqCst) as *mut c_void);
    if h.0.is_null() {
        return;
    }
    let st = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE
        } else {
            0
        },
        dwWin32ExitCode: exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: wait_hint_ms,
    };
    // SAFETY: h は RegisterServiceCtrlHandlerExW が返したハンドル
    unsafe {
        let _ = SetServiceStatus(h, &st);
    }
}

unsafe extern "system" fn handler(
    control: u32,
    event_type: u32,
    event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
            // ここでは止める印を立てて伝え、待ち受けを起こすだけにする（ゼロ化は利用者の状態のロックを
            // 待ちうるので、service_main の終わりで 1 回だけ行う）
            STOP.store(true, Ordering::SeqCst);
            set_status(SERVICE_STOP_PENDING, 0, 10_000);
            // 待ち受けのループが ConnectNamedPipe で止まっているかもしれない。インスタンスを作る直前に
            // 起こしても届かないので、ループが終わるまで繰り返し起こす
            let _ = thread::Builder::new().spawn(|| {
                while !SERVE_DONE.load(Ordering::SeqCst) {
                    poke_pipe();
                    thread::sleep(Duration::from_millis(100));
                }
            });
            0
        }
        SERVICE_CONTROL_SESSIONCHANGE => {
            if event_type == WTS_SESSION_LOGOFF && !event_data.is_null() {
                // SAFETY: SESSIONCHANGE の event_data は WTSSESSION_NOTIFICATION を指す
                let session =
                    unsafe { (*(event_data as *const WtsSessionNotification)).session_id };
                if let Some(t) = TABLE.get() {
                    t.lock_session(session);
                }
            }
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// 待ち受けている `ConnectNamedPipe` を起こすため、自分のパイプにつないですぐ閉じる。
fn poke_pipe() {
    let _ = OpenOptions::new().read(true).open(SERVICE_PIPE_NAME);
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // SAFETY: 名前は NUL 終端。handler は 'static な関数
    let registered =
        unsafe { RegisterServiceCtrlHandlerExW(&HSTRING::from(SERVICE_NAME), Some(handler), None) };
    let Ok(h) = registered else {
        return;
    };
    STATUS_HANDLE.store(h.0 as isize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0, 30_000);
    let served = serve();
    SERVE_DONE.store(true, Ordering::SeqCst);
    // 新しい要求は止めてある（接続のスレッドは STOP を見て抜け、見張りが I/O を取り消す）。
    // 接続のスレッドの終わりを待ってから（上限 STOP_WAIT）、全利用者をゼロ化して止まったと伝える
    STOP.store(true, Ordering::SeqCst);
    if let Some(conns) = CONNS.get() {
        set_status(
            SERVICE_STOP_PENDING,
            0,
            STOP_WAIT.as_millis() as u32 + 1_000,
        );
        let until = Instant::now() + STOP_WAIT;
        while conns.active() > 0 && Instant::now() < until {
            conns.sweep(Instant::now(), true);
            thread::sleep(Duration::from_millis(50));
        }
    }
    if let Some(t) = TABLE.get() {
        t.wipe_all();
    }
    match served {
        Ok(()) => set_status(SERVICE_STOPPED, 0, 0),
        Err(m) => {
            log_event(
                EVENTLOG_ERROR_TYPE,
                &format!("serk-agent を起動できません: {m}"),
            );
            set_status(SERVICE_STOPPED, ERROR_GEN_FAILURE, 0);
        }
    }
}

/// 利用者の SID から、その利用者の状態を作る（[`UserTable`] の `open`）。
///
/// 利用者のフォルダか `enrollment.json` が無ければ、登録していない（`None`）。
fn opener(agent: PathBuf, service_sid: String) -> Opener<ServicePlatform> {
    Box::new(move |sid| {
        let Some(dir) = svcdir::user_dir(&agent, sid, &service_sid)? else {
            return Ok(None);
        };
        let Some(enrollment) = svcdir::read_file(&dir, ENROLLMENT_FILE, &service_sid)? else {
            return Ok(None);
        };
        let key = parse_enrollment(&enrollment, sid)?;
        // ポリシーは利用者が書けないフォルダから読む。解釈できなければ、緩いポリシーで動かさない
        let policy_bytes = svcdir::read_file(&dir, POLICY_FILE, &service_sid)?;
        let policy_present = policy_bytes.is_some();
        let policy = match policy_bytes {
            Some(bytes) => {
                PolicyConfig::from_json(&bytes).map_err(|e| format!("{POLICY_FILE}: {e}"))?
            }
            None => PolicyConfig::default(),
        };
        // 版番号を読めなければ使わない（0 とみなすと、版番号が戻る）
        let version = parse_policy_version(
            svcdir::read_file(&dir, POLICY_VERSION_FILE, &service_sid)?.as_deref(),
        )?;
        Service::new(policy, None, ServicePlatform::new(dir, service_sid.clone()))
            .into_signed(key, sid.to_string(), version, policy_present)
            .map(Some)
    })
}

fn serve() -> Result<(), String> {
    let service = lookup_account_sid(SERVICE_ACCOUNT)?;
    let service_sid = service.to_string_sid()?;
    // 仮想アカウントで動いていなければ起動しない（パイプの所有者がサービスの SID にならないため）
    let me = current_user_sid_string()?;
    if me != service_sid {
        return Err(format!(
            "{SERVICE_ACCOUNT} ではないアカウント（{me}）で起動されました"
        ));
    }
    let agent = svcdir::agent_dir()?;
    if !svcdir::verify_root(&agent, &service_sid)? {
        return Err(format!(
            "{} がありません（インストールし直してください）",
            agent.display()
        ));
    }
    let table = Arc::new(UserTable::new(opener(agent, service_sid.clone())));
    let _ = TABLE.set(Arc::clone(&table));
    let sddl = service_pipe_sddl(&service_sid).ok_or("サービスの SID の形が想定と違います")?;
    let sd = SecurityDescriptor::from_sddl(&sddl)?;

    // 解錠の期限を過ぎたら、要求が来なくてもロックしてゼロ化する
    {
        let table = Arc::clone(&table);
        thread::spawn(move || {
            while !STOP.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_secs(1));
                table.tick();
            }
        });
    }

    // 識別の前から、同時に処理する接続の数と、行を待つ時間に上限を置く。見張りは期限を過ぎた接続の
    // スレッドの I/O を取り消す（止めるときは全部）。取り消しは待たずに戻るので、見張りは止まらない
    let conns = Arc::new(ConnTable::<ThreadCancel>::new(MAX_CONNECTIONS));
    let _ = CONNS.set(Arc::clone(&conns));
    {
        let conns = Arc::clone(&conns);
        thread::spawn(move || {
            loop {
                thread::sleep(Duration::from_secs(1));
                conns.sweep(Instant::now(), STOP.load(Ordering::SeqCst));
            }
        });
    }

    // パイプの名前を、サービスが止まるまで自分の接続で押さえる（接続を渡してから次のインスタンスを
    // 作るまでのあいだに名前が空き、同じユーザーのプロセスに取られないため）。同じ名前のパイプが
    // 既にあれば、ここで止まる。押さえられてから、起動したと伝える
    // 押さえるまでに先につながったクライアント（再起動を待っていたブリッジなど）は、そのまま処理する。
    // 押さえ直しの回数を超えたら起動をやめる（理由は service_main がイベントログに書く）
    let (_holder, early) = hold_name(SERVICE_PIPE_NAME, &sd).map_err(|e| {
        format!("{e}（同じ名前のパイプが既にあるなら、別のプロセスが先に作った可能性があります）")
    })?;
    let mut early = early.into_iter();
    set_status(SERVICE_RUNNING, 0, 0);
    log_event(
        EVENTLOG_INFORMATION_TYPE,
        &format!("serk-agent {} を起動しました", env!("CARGO_PKG_VERSION")),
    );
    let mut failures = 0u32;
    while !STOP.load(Ordering::SeqCst) {
        let accepted = match early.next() {
            Some(c) => Ok(c),
            None => accept(SERVICE_PIPE_NAME, &sd, false),
        };
        let (pipe, client_pid) = match accepted {
            Ok(c) => c,
            Err(e) => {
                failures += 1;
                if failures >= MAX_ACCEPT_FAILURES {
                    return Err(format!(
                        "パイプのインスタンスを作れない状態が続きました: {e}"
                    ));
                }
                thread::sleep(Duration::from_millis(100));
                continue;
            }
        };
        failures = 0;
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        let Some(watched) = conns.register(Instant::now(), FIRST_LINE_TIMEOUT) else {
            // 上限を超えた接続は、何も読まずに閉じる
            continue;
        };
        let table = Arc::clone(&table);
        // スレッドを作れなくても、サービスは止めない（その接続を閉じるだけ）
        let _ = thread::Builder::new().spawn(move || {
            match ThreadCancel::current() {
                Ok(c) => watched.set_cancel(c),
                Err(_) => return,
            }
            let _ = serve_connection(pipe, client_pid, &table, &watched);
        });
    }
    Ok(())
}

/// 接続のスレッドの同期 I/O を取り消す（`CancelSynchronousIo`。待たずに戻る）。
struct ThreadCancel(HANDLE);

// スレッドのハンドルはプロセスの中で共有でき、どのスレッドから使ってもよい
unsafe impl Send for ThreadCancel {}
unsafe impl Sync for ThreadCancel {}

impl ThreadCancel {
    /// いまのスレッドのハンドルを、取り消しの権利（`THREAD_TERMINATE`）で開く。
    fn current() -> Result<Self, String> {
        // SAFETY: 自分のスレッドを開く。閉じるのは Drop
        unsafe {
            OpenThread(THREAD_TERMINATE, false, GetCurrentThreadId())
                .map(Self)
                .map_err(|e| win_err("OpenThread", &e))
        }
    }
}

impl Cancel for ThreadCancel {
    fn cancel(&self) {
        // SAFETY: 開いたままのスレッドのハンドル。保留中の同期 I/O が無ければ何もせずに戻る
        unsafe {
            let _ = CancelSynchronousIo(self.0);
        }
    }
}

impl Drop for ThreadCancel {
    fn drop(&mut self) {
        // SAFETY: current が開いたハンドル
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// 1 本の接続を処理する。行ごとに要求を読み、応答を 1 行返す（v2）。
///
/// 止める指示のあと（STOP）と、見張りに取り消されたあとは、新しい要求を処理せずに抜ける。
fn serve_connection(
    pipe: File,
    client_pid: u32,
    table: &UserTable<ServicePlatform>,
    watched: &Watched<ThreadCancel>,
) -> io::Result<()> {
    let stopped = || STOP.load(Ordering::SeqCst) || watched.is_cancelled();
    let mut writer = pipe.try_clone()?;
    let mut reader = ZeroizingReader::new(pipe);
    let mut line = Zeroizing::new(Vec::new());
    let conn = ConnectionInfo {
        pipe_client_pid: client_pid,
    };
    let mut identity: Option<(String, u32)> = None;
    loop {
        if stopped() {
            return Ok(());
        }
        let kind = read_bounded_line(&mut reader, MAX_LINE_BYTES, &mut line)?;
        if kind == LineRead::Eof || stopped() {
            zero_and_clear(&mut line);
            return Ok(());
        }
        // 応答を書き終えるまでと、次の行を待つあいだの期限
        watched.extend(Instant::now(), IDLE_TIMEOUT);
        // 相手の SID とセッションを、トークンから取る（偽装は 1 度読んだあとでないとできない）
        if identity.is_none() {
            match client_identity(reader.get_ref()) {
                Ok(id) => identity = Some(id),
                Err(_) => {
                    zero_and_clear(&mut line);
                    return Ok(());
                }
            }
        }
        let Some((sid, session)) = &identity else {
            return Ok(());
        };
        let resp = if kind == LineRead::TooLong {
            too_long_response()
        } else {
            // サービスモードの Service は Control::Shutdown を返さない（その利用者をロックするだけ）
            table.handle_line(sid, *session, &line, &conn).0
        };
        zero_and_clear(&mut line);
        // 取り消された接続には、応答も書かない（書き込みで止まって枠を占めないため）
        if stopped() {
            return Ok(());
        }
        let out = resp.to_line_version(SERVICE_PROTOCOL_VERSION);
        drop(resp);
        writer.write_all(&out)?;
        writer.flush()?;
    }
}
