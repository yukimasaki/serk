//! サービスの側：登録と削除、サービスとしての本体（パイプの待ち受け）。
//!
//! サービスは起動したときに、セッション 0 の仮想アカウントで次を確かめ、パイプの `info` の応答で返す。
//!
//! - 自分のトークンのユーザー（サービスの SID になるか）
//! - DPAPI（`CryptProtectData` → `CryptUnprotectData`）がそのまま戻るか（項目 1）
//! - `KeyCredentialManager` をサービスの中から呼べるか（ADR 0011 は「呼べないものとして設計する」）
//!
//! パイプの DACL は ADR 0011 の 2 と同じ（サービスの SID と `SY` に `GA`、`AU` に `0x12019b`）。
//! 所有者は SDDL に書かず、サービスのトークンの既定の所有者に任せる（それが項目 3 の確かめる点）。
//! `msg` の要求を受けたら、接続元のセッションに `WTSSendMessageW` で確認の画面を出す（項目 8）。

use std::ffi::c_void;
use std::io::{Read as _, Write as _};
use std::os::windows::io::FromRawHandle;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, OnceLock, mpsc};
use std::time::{Duration, Instant};

use windows::Security::Credentials::{KeyCredentialManager, KeyCredentialStatus};
use windows::Win32::Foundation::{
    ERROR_PIPE_CONNECTED, GENERIC_READ, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows::Win32::Security::{
    PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_NONE, FlushFileBuffers, OPEN_EXISTING, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, ImpersonateNamedPipeClient,
    PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT,
};
use windows::Win32::System::RemoteDesktop::{WTS_CURRENT_SERVER_HANDLE, WTSSendMessageW};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx,
    RegisterServiceCtrlHandlerExW, SC_HANDLE, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_STOP, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOP,
    SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
    SetServiceStatus, StartServiceCtrlDispatcherW, StartServiceW,
};
use windows::Win32::System::Threading::{GetCurrentProcessId, GetCurrentThread, OpenThreadToken};
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONQUESTION, MB_YESNO, MESSAGEBOX_RESULT};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use super::util::{
    INSTALL_DIR_LABEL, OwnedHandle, current_user_sid, last_err, lookup_account_sid,
    program_data_dir, session_of, token_session_id, token_user_sid, verify_admin_only, win_err,
    with_timeout,
};
use super::{EXE_NAME, KEY_NAME, PIPE_NAME, SERVICE_ACCOUNT, SERVICE_NAME};
use crate::report::{Report, Verdict};

/// 確認の画面のタイトルと文面。利用者のプロセスが出す偽の画面（`check`）も同じものを使う。
pub const MSG_TITLE: &str = "serk-probe の確認";
pub const MSG_TEXT: &str = "serk-probe：この画面を出したプロセスを確かめています。\n\
同じ文面の画面が 2 つ出ます。重なっていたら片方をずらして見比べてから、どちらも［はい］を押してください。";
/// サービスの画面が応答を待つ秒数。
pub const MSG_TIMEOUT_SECS: u32 = 120;

const DELETE: u32 = 0x0001_0000;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const ERROR_CALL_NOT_IMPLEMENTED: u32 = 120;

// ---------------------------------------------------------------------------
// SCM のハンドルと状態
// ---------------------------------------------------------------------------

pub struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 自分が開いたハンドル
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

pub fn open_scm(access: u32) -> Result<ScHandle, windows::core::Error> {
    // SAFETY: ローカルの SCM を開く
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }.map(ScHandle)
}

pub fn open_service(scm: &ScHandle, access: u32) -> Result<ScHandle, windows::core::Error> {
    // SAFETY: scm は開いた SCM
    unsafe { OpenServiceW(scm.0, &HSTRING::from(SERVICE_NAME), access) }.map(ScHandle)
}

/// サービスの状態と PID。
pub fn query_status(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, String> {
    let mut buf = [0u8; size_of::<SERVICE_STATUS_PROCESS>()];
    let mut needed = 0u32;
    // SAFETY: buf は SERVICE_STATUS_PROCESS の大きさ。読み出しは read_unaligned で行う
    unsafe {
        QueryServiceStatusEx(svc.0, SC_STATUS_PROCESS_INFO, Some(&mut buf), &mut needed)
            .map_err(|e| win_err("QueryServiceStatusEx", &e))?;
        Ok(std::ptr::read_unaligned(
            buf.as_ptr() as *const SERVICE_STATUS_PROCESS
        ))
    }
}

/// サービスの `ImagePath` と、動かすアカウントの名前（`QueryServiceConfigW`）。
pub fn query_config(svc: &ScHandle) -> Result<(String, String), String> {
    let mut needed = 0u32;
    // SAFETY: 1 回目は大きさを得る。2 回目は得た大きさのバッファを渡し、構造体の中のポインタは
    // 同じバッファの中を指す
    unsafe {
        let _ = QueryServiceConfigW(svc.0, None, 0, &mut needed);
        if needed == 0 {
            return Err(last_err("QueryServiceConfigW"));
        }
        let mut buf = vec![0u64; (needed as usize).div_ceil(8)];
        let cfg = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
        QueryServiceConfigW(svc.0, Some(cfg), needed, &mut needed)
            .map_err(|e| win_err("QueryServiceConfigW", &e))?;
        let image = (*cfg)
            .lpBinaryPathName
            .to_string()
            .map_err(|e| e.to_string())?;
        let account = (*cfg)
            .lpServiceStartName
            .to_string()
            .map_err(|e| e.to_string())?;
        Ok((image, account))
    }
}

/// install が登録する `ImagePath`。
fn expected_image(dir: &Path) -> String {
    format!("\"{}\" service", dir.join(EXE_NAME).display())
}

/// install がフォルダに置く目印のファイルと、その中身。uninstall は、これがあり、
/// フォルダが管理者だけ書ける状態のときだけ、フォルダを消す。
const MARKER_FILE: &str = "serk-probe.marker";
const MARKER_TEXT: &str = "serk-win-probe install marker v1\n";

pub fn state_name(s: SERVICE_STATUS_CURRENT_STATE) -> &'static str {
    match s {
        SERVICE_STOPPED => "停止",
        SERVICE_START_PENDING => "開始中",
        SERVICE_STOP_PENDING => "停止中",
        SERVICE_RUNNING => "実行中",
        _ => "そのほか",
    }
}

fn wait_state(
    svc: &ScHandle,
    want: SERVICE_STATUS_CURRENT_STATE,
    secs: u64,
) -> Result<SERVICE_STATUS_PROCESS, String> {
    let deadline = Instant::now() + Duration::from_secs(secs);
    loop {
        let st = query_status(svc)?;
        if st.dwCurrentState == want || Instant::now() > deadline {
            return Ok(st);
        }
        if want == SERVICE_RUNNING && st.dwCurrentState == SERVICE_STOPPED {
            return Ok(st);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// SDDL から作ったセキュリティ記述子。破棄時に `LocalFree` する。
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = HSTRING::from(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: wide は NUL 終端。作られた記述子は Drop で解放する
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &wide,
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| win_err("ConvertStringSecurityDescriptorToSecurityDescriptorW", &e))?;
        }
        Ok(Self(sd))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0.0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: from_sddl が LocalAlloc で作った記述子
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

// ---------------------------------------------------------------------------
// install / uninstall（管理者）
// ---------------------------------------------------------------------------

/// サービスを登録して起動する。
pub fn install(r: &mut Report) {
    let dir = match program_data_dir() {
        Ok(d) => d,
        Err(e) => return r.add(Verdict::Error, "準備", e),
    };
    if dir.exists() {
        return r.add(
            Verdict::Error,
            "準備",
            format!(
                "{INSTALL_DIR_LABEL} が既にあります。前の確かめの残りなら uninstall で消えます（プローブが作ったと確かめられたものだけを消し、ほかは残します）"
            ),
        );
    }
    // 継承を切り、SYSTEM と Administrators だけが書けるフォルダにする（利用者が実行ファイルの横に
    // DLL を置けないようにする）。サービスのアカウント（SERVICE を含む）と利用者は読めるだけ
    let sd = match SecurityDescriptor::from_sddl(
        "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;SU)(A;OICI;0x1200a9;;;AU)",
    ) {
        Ok(sd) => sd,
        Err(e) => return r.add(Verdict::Error, "準備", e),
    };
    let sa = sd.attributes();
    // SAFETY: sa と sd は呼び出しのあいだ生きている
    if let Err(e) = unsafe { CreateDirectoryW(&HSTRING::from(dir.as_os_str()), Some(&sa)) } {
        return r.add(Verdict::Error, "準備", win_err("CreateDirectoryW", &e));
    }
    if let Err(e) = verify_admin_only(&dir, true) {
        return r.add(
            Verdict::Error,
            "準備",
            format!("作った {INSTALL_DIR_LABEL} の所有者か DACL が想定と違う: {e}"),
        );
    }
    if let Err(e) = std::fs::write(dir.join(MARKER_FILE), MARKER_TEXT) {
        return r.add(
            Verdict::Error,
            "準備",
            format!("目印のファイルを書けない: {e}"),
        );
    }
    let target = dir.join(EXE_NAME);
    let copied = std::env::current_exe()
        .map_err(|e| e.to_string())
        .and_then(|src| std::fs::copy(src, &target).map_err(|e| e.to_string()));
    if let Err(e) = copied {
        return r.add(
            Verdict::Error,
            "準備",
            format!("実行ファイルを写せません: {e}"),
        );
    }
    r.add(
        Verdict::Info,
        "準備",
        format!("実行ファイルを {INSTALL_DIR_LABEL}\\{EXE_NAME} に写しました"),
    );

    let scm = match open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE) {
        Ok(s) => s,
        Err(e) => return r.add(Verdict::Error, "準備", win_err("OpenSCManagerW", &e)),
    };
    let image = expected_image(&dir);
    // SAFETY: 文字列は呼び出しのあいだ生きている。仮想アカウントなのでパスワードは渡さない
    let created = unsafe {
        CreateServiceW(
            scm.0,
            &HSTRING::from(SERVICE_NAME),
            &HSTRING::from("serk probe（ADR 0011 の確かめ、一時的）"),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL,
            &HSTRING::from(image),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            &HSTRING::from(SERVICE_ACCOUNT),
            PCWSTR::null(),
        )
    };
    let svc = match created {
        Ok(h) => ScHandle(h),
        Err(e) if super::util::is_win32(&e, ERROR_SERVICE_EXISTS) => {
            return r.add(
                Verdict::Error,
                "準備",
                format!(
                    "サービス {SERVICE_NAME} が既にあります。前の確かめの残りなら uninstall で消えます（プローブが登録したと確かめられたときだけ消します）"
                ),
            );
        }
        Err(e) => return r.add(Verdict::Error, "準備", win_err("CreateServiceW", &e)),
    };
    r.add(
        Verdict::Info,
        "準備",
        format!("サービス {SERVICE_NAME} を {SERVICE_ACCOUNT} で登録しました"),
    );
    // SAFETY: svc は SERVICE_ALL_ACCESS で開いたサービス
    if let Err(e) = unsafe { StartServiceW(svc.0, None) } {
        return r.add(Verdict::Error, "準備", win_err("StartServiceW", &e));
    }
    match wait_state(&svc, SERVICE_RUNNING, 60) {
        Ok(st) if st.dwCurrentState == SERVICE_RUNNING => r.add(
            Verdict::Info,
            "準備",
            format!("サービスが起動しました（PID {}）", st.dwProcessId),
        ),
        Ok(st) => r.add(
            Verdict::Error,
            "準備",
            format!(
                "サービスが起動しません（状態 {}、終了コード {}）",
                state_name(st.dwCurrentState),
                st.dwWin32ExitCode
            ),
        ),
        Err(e) => r.add(Verdict::Error, "準備", e),
    }
}

/// サービスを止めて消し、フォルダと Windows Hello の鍵を消す。
///
/// 消すのは、プローブが作ったと確かめられたものだけ（ADR 0011 の、既にあるパスが確かめに通らなければ
/// 中身を消さない方針と同じ）。
///
/// - サービス：`ImagePath` が install の登録した値と一致し、アカウントが `NT SERVICE\serk-probe`
/// - フォルダ：管理者だけが書ける状態で、目印のファイルがあり、中身がプローブの置くファイルだけ
pub fn uninstall(r: &mut Report) {
    let dir = match program_data_dir() {
        Ok(d) => d,
        Err(e) => return r.add(Verdict::Error, "片付け", e),
    };
    // サービスが無いか、プローブのサービスを止めて消したか、残したサービスがプローブのフォルダを
    // 使っていないときだけ、フォルダを消す
    let mut service_gone = false;
    match open_scm(SC_MANAGER_CONNECT) {
        Err(e) => r.add(Verdict::Error, "片付け", win_err("OpenSCManagerW", &e)),
        Ok(scm) => match open_service(
            &scm,
            SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | DELETE,
        ) {
            Err(e) if super::util::is_win32(&e, ERROR_SERVICE_DOES_NOT_EXIST) => {
                service_gone = true;
                r.add(Verdict::Info, "片付け", "サービスは登録されていません")
            }
            Err(e) => r.add(Verdict::Error, "片付け", win_err("OpenServiceW", &e)),
            Ok(svc) => match query_config(&svc) {
                Err(e) => r.add(
                    Verdict::Error,
                    "片付け",
                    format!("サービスの登録を読めないので、消さずに残す: {e}"),
                ),
                Ok((image, account))
                    if !image.eq_ignore_ascii_case(&expected_image(&dir))
                        || !account.eq_ignore_ascii_case(SERVICE_ACCOUNT) =>
                {
                    r.add(
                        Verdict::Error,
                        "片付け",
                        format!(
                            "サービス {SERVICE_NAME} は、ImagePath かアカウントが install の登録と違う。プローブが作ったと確かめられないので、止めも消しもせずに残す"
                        ),
                    );
                    // そのサービスがプローブのフォルダを使っていなければ、フォルダは消してよい
                    let ours = dir.display().to_string().to_ascii_lowercase();
                    service_gone = !image.to_ascii_lowercase().contains(&ours);
                }
                Ok(_) => service_gone = stop_and_delete(r, &svc),
            },
        },
    }
    if !dir.exists() {
        r.add(
            Verdict::Info,
            "片付け",
            format!("{INSTALL_DIR_LABEL} はありません"),
        );
    } else if !service_gone {
        r.add(
            Verdict::Error,
            "片付け",
            format!(
                "{INSTALL_DIR_LABEL} を使うサービスが残っているので、{INSTALL_DIR_LABEL} を消していない"
            ),
        );
    } else {
        match probe_owned_files(&dir) {
            Ok(files) => remove_probe_dir(r, &dir, &files),
            Err(e) => r.add(
                Verdict::Error,
                "片付け",
                format!(
                    "{INSTALL_DIR_LABEL} はプローブが作ったと確かめられないので、消さずに残す: {e}"
                ),
            ),
        }
    }
    super::hello::delete_key(r);
}

/// プローブのサービスを止め、止まったことを確かめてから消す。消せたら真。
fn stop_and_delete(r: &mut Report, svc: &ScHandle) -> bool {
    let mut st = SERVICE_STATUS::default();
    // SAFETY: svc は SERVICE_STOP で開いたサービス
    match unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } {
        Ok(()) => {}
        Err(e) if super::util::is_win32(&e, ERROR_SERVICE_NOT_ACTIVE) => {}
        Err(e) => r.add(Verdict::Error, "片付け", win_err("ControlService", &e)),
    }
    match wait_state(svc, SERVICE_STOPPED, 30) {
        Ok(st) if st.dwCurrentState == SERVICE_STOPPED => {
            // SAFETY: svc は DELETE で開いたサービス
            match unsafe { DeleteService(svc.0) } {
                Ok(()) => {
                    r.add(Verdict::Info, "片付け", "サービスを止めて削除しました");
                    true
                }
                Err(e) => {
                    r.add(Verdict::Error, "片付け", win_err("DeleteService", &e));
                    false
                }
            }
        }
        Ok(st) => {
            r.add(
                Verdict::Error,
                "片付け",
                format!(
                    "サービスが 30 秒で止まらない（状態 {}）。削除していない。開いている確認の画面を閉じてから、uninstall を流し直す",
                    state_name(st.dwCurrentState)
                ),
            );
            false
        }
        Err(e) => {
            r.add(Verdict::Error, "片付け", e);
            false
        }
    }
}

/// フォルダがプローブの作ったものか確かめ、消してよいファイルの一覧を返す。
fn probe_owned_files(dir: &Path) -> Result<Vec<PathBuf>, String> {
    verify_admin_only(dir, true)?;
    let marker = dir.join(MARKER_FILE);
    verify_admin_only(&marker, false).map_err(|e| format!("{MARKER_FILE}: {e}"))?;
    let text = std::fs::read_to_string(&marker).map_err(|e| format!("{MARKER_FILE}: {e}"))?;
    if text != MARKER_TEXT {
        return Err(format!("{MARKER_FILE} の中身が違う"));
    }
    let allowed = [EXE_NAME, MARKER_FILE, super::hello::ADMIN_FINGERPRINT_FILE];
    let mut files = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("中身を読めない: {e}"))? {
        let entry = entry.map_err(|e| format!("中身を読めない: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !allowed.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
            return Err(format!("プローブが置かないもの（{name}）がある"));
        }
        let ty = entry.file_type().map_err(|e| format!("{name}: {e}"))?;
        if !ty.is_file() {
            return Err(format!("{name} が普通のファイルではない"));
        }
        files.push(entry.path());
    }
    // 目印は最後に消す（途中で止まっても、次の uninstall でまた確かめられるように）
    files.sort_by_key(|p| p.file_name().is_some_and(|n| n == MARKER_FILE));
    Ok(files)
}

/// 確かめたファイルを 1 つずつ消し、空になったフォルダを消す。サービスのプロセスが終わるまで
/// 実行ファイルを消せないことがあるので、何度か試す。
fn remove_probe_dir(r: &mut Report, dir: &Path, files: &[PathBuf]) {
    let mut last = String::new();
    for _ in 0..20 {
        let mut all = true;
        for f in files {
            if f.exists()
                && let Err(e) = std::fs::remove_file(f)
            {
                all = false;
                last = e.to_string();
                break;
            }
        }
        if all {
            match std::fs::remove_dir(dir) {
                Ok(()) => {
                    return r.add(
                        Verdict::Info,
                        "片付け",
                        format!("{INSTALL_DIR_LABEL} を削除しました"),
                    );
                }
                Err(e) => last = e.to_string(),
            }
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    r.add(
        Verdict::Error,
        "片付け",
        format!("{INSTALL_DIR_LABEL} を削除できません: {last}"),
    );
}

// ---------------------------------------------------------------------------
// サービスの本体
// ---------------------------------------------------------------------------

static STATUS_HANDLE: AtomicIsize = AtomicIsize::new(0);
static STOP: AtomicBool = AtomicBool::new(false);
/// サービスが起動したときに確かめた結果（`info` の応答の前半）。
static SELF_INFO: OnceLock<String> = OnceLock::new();

/// SCM に入口を渡す。サービスが止まるまで戻らない。
pub fn run_dispatcher() -> Result<(), String> {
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
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }.map_err(|e| {
        win_err(
            "StartServiceCtrlDispatcherW（このコマンドは SCM から起動されたときだけ使う）",
            &e,
        )
    })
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
            SERVICE_ACCEPT_STOP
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
    _event_type: u32,
    _event_data: *mut c_void,
    _context: *mut c_void,
) -> u32 {
    match control {
        SERVICE_CONTROL_STOP => {
            STOP.store(true, Ordering::SeqCst);
            set_status(SERVICE_STOP_PENDING, 0, 10_000);
            poke_pipe();
            0
        }
        SERVICE_CONTROL_INTERROGATE => 0,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

/// 待ち受けている `ConnectNamedPipe` を起こすため、自分のパイプにつないですぐ閉じる。
fn poke_pipe() {
    // SAFETY: 開けたハンドルはすぐ閉じる
    unsafe {
        if let Ok(h) = CreateFileW(
            &HSTRING::from(PIPE_NAME),
            GENERIC_READ.0,
            FILE_SHARE_NONE,
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            None,
        ) {
            drop(OwnedHandle(h));
        }
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    // SAFETY: 名前は NUL 終端。handler は 'static な関数
    let registered =
        unsafe { RegisterServiceCtrlHandlerExW(&HSTRING::from(SERVICE_NAME), Some(handler), None) };
    let Ok(h) = registered else {
        return;
    };
    STATUS_HANDLE.store(h.0 as isize, Ordering::SeqCst);
    set_status(SERVICE_START_PENDING, 0, 60_000);
    let _ = SELF_INFO.set(self_info());
    match serve() {
        // 止める指示で処理中の接続を残して止まったときも、SERVICE_STOPPED を伝える。
        // service_main が戻るとディスパッチャが戻り、プロセスが終わって残ったスレッドも終わる
        Ok(()) => set_status(SERVICE_STOPPED, 0, 0),
        // 失敗したら ERROR_GEN_FAILURE（31）で止める（install の報告に終了コードとして出る）
        Err(_) => set_status(SERVICE_STOPPED, 31, 0),
    }
}

/// サービスが起動したときに、自分の環境を確かめる。
fn self_info() -> String {
    let mut out = String::new();
    match current_user_sid() {
        Ok(me) => {
            out.push_str(&format!("service_token_user: {}\n", me.to_sddl()));
            match lookup_account_sid(SERVICE_ACCOUNT) {
                Ok(expected) => out.push_str(&format!(
                    "service_token_user_is_service_sid: {}\n",
                    if expected.equals(me.psid()) {
                        "yes"
                    } else {
                        "no"
                    }
                )),
                Err(e) => out.push_str(&format!("service_token_user_is_service_sid: error {e}\n")),
            }
        }
        Err(e) => out.push_str(&format!("service_token_user: error {e}\n")),
    }
    // SAFETY: 引数なし
    let pid = unsafe { GetCurrentProcessId() };
    match session_of(pid) {
        Ok(s) => out.push_str(&format!("service_session: {s}\n")),
        Err(e) => out.push_str(&format!("service_session: error {e}\n")),
    }
    // 実際のパスは出さず、サービス専用のプロファイルかどうかだけを書く
    let profile = std::env::var("USERPROFILE").unwrap_or_default();
    let expected_tail = format!("\\ServiceProfiles\\{SERVICE_NAME}");
    let profile_label = if profile.is_empty() {
        "(USERPROFILE なし)".to_string()
    } else if profile
        .to_ascii_lowercase()
        .ends_with(&expected_tail.to_ascii_lowercase())
    {
        format!("%SystemRoot%{expected_tail}（サービス専用のプロファイル）")
    } else {
        "サービス専用のプロファイル（ServiceProfiles の下）ではない".to_string()
    };
    out.push_str(&format!("service_profile: {profile_label}\n"));
    out.push_str(&format!("dpapi: {}\n", dpapi_roundtrip()));
    let hello = with_timeout(20, || {
        let supported = KeyCredentialManager::IsSupportedAsync()
            .and_then(|op| op.join())
            .map(|b| b.to_string())
            .unwrap_or_else(|e| win_err("IsSupportedAsync", &e));
        let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(KEY_NAME))
            .and_then(|op| op.join())
            .and_then(|r| r.Status())
            .map(|s| key_status_name(s).to_string())
            .unwrap_or_else(|e| win_err("OpenAsync", &e));
        format!(
            "service_keycredential_supported: {supported}\nservice_keycredential_open: {opened}\n"
        )
    });
    out.push_str(&hello.unwrap_or_else(|| {
        "service_keycredential_supported: 20 秒で戻らない\nservice_keycredential_open: -\n"
            .to_string()
    }));
    out
}

pub fn key_status_name(s: KeyCredentialStatus) -> &'static str {
    match s {
        KeyCredentialStatus::Success => "Success",
        KeyCredentialStatus::UnknownError => "UnknownError",
        KeyCredentialStatus::NotFound => "NotFound",
        KeyCredentialStatus::UserCanceled => "UserCanceled",
        KeyCredentialStatus::UserPrefersPassword => "UserPrefersPassword",
        KeyCredentialStatus::CredentialAlreadyExists => "CredentialAlreadyExists",
        KeyCredentialStatus::SecurityDeviceLocked => "SecurityDeviceLocked",
        _ => "そのほか",
    }
}

fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// 乱数の 32 バイトを DPAPI で保護して取り出し、同じ値に戻るか。値そのものは出さない。
fn dpapi_roundtrip() -> String {
    let mut data = [0u8; 32];
    if getrandom::getrandom(&mut data).is_err() {
        return "error getrandom".into();
    }
    let input = blob(&data);
    let mut protected = CRYPT_INTEGER_BLOB::default();
    // SAFETY: 入力は呼び出しのあいだ生きている。出力は LocalFree で解放する
    unsafe {
        if let Err(e) = CryptProtectData(
            &input,
            &HSTRING::from("serk-probe"),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut protected,
        ) {
            return format!("error {}", win_err("CryptProtectData", &e));
        }
        let mut plain = CRYPT_INTEGER_BLOB::default();
        let r = CryptUnprotectData(
            &protected,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut plain,
        );
        let size = protected.cbData;
        let _ = LocalFree(Some(HLOCAL(protected.pbData as *mut c_void)));
        if let Err(e) = r {
            return format!("error {}", win_err("CryptUnprotectData", &e));
        }
        let back = std::slice::from_raw_parts(plain.pbData, plain.cbData as usize) == data;
        std::ptr::write_bytes(plain.pbData, 0, plain.cbData as usize);
        let _ = LocalFree(Some(HLOCAL(plain.pbData as *mut c_void)));
        if back {
            format!("ok（保護したデータ {size} バイト）")
        } else {
            "error 取り出した値が違う".into()
        }
    }
}

/// パイプで待ち受ける。止める指示が来るまで、1 接続ずつ処理する。
///
/// インスタンスは 1 つだけ作り、同じハンドルで接続と切断を繰り返す。切断のたびに閉じて作り直すと、
/// そのあいだパイプの名前が消え、利用者が同じ名前のパイプを作れてしまう（項目 3-3 が誤って NG になる）。
/// 接続の処理は別のスレッドで行い、止める指示が来たら処理の終わりを待たずに止まる
/// （確認の画面が開いたままでも止められるように。プロセスが終わるとそのスレッドも終わる）。
fn serve() -> Result<(), String> {
    let me = current_user_sid()?.to_sddl();
    let sd =
        SecurityDescriptor::from_sddl(&format!("D:P(A;;GA;;;SY)(A;;GA;;;{me})(A;;0x12019b;;;AU)"))?;
    let sa = sd.attributes();
    let name = HSTRING::from(PIPE_NAME);
    // SAFETY: name と sa は呼び出しのあいだ生きている
    let h = unsafe {
        CreateNamedPipeW(
            &name,
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            // 本番（ADR 0011）と同じく上限を付けない。インスタンスを足せるかは DACL だけで決まる
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            Some(&sa),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        return Err(last_err("CreateNamedPipeW"));
    }
    let pipe = Arc::new(OwnedHandle(h));
    set_status(SERVICE_RUNNING, 0, 0);
    while !STOP.load(Ordering::SeqCst) {
        // SAFETY: pipe は作ったパイプのインスタンス
        match unsafe { ConnectNamedPipe(pipe.0, None) } {
            Ok(()) => {}
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
            Err(_) => {
                // SAFETY: 接続に失敗したインスタンスを、次の接続のために切り離す
                unsafe {
                    let _ = DisconnectNamedPipe(pipe.0);
                }
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
        }
        if STOP.load(Ordering::SeqCst) {
            break;
        }
        let (tx, rx) = mpsc::channel();
        let worker = Arc::clone(&pipe);
        std::thread::spawn(move || {
            handle_client(&worker);
            let _ = tx.send(());
        });
        loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                Err(mpsc::RecvTimeoutError::Timeout) if STOP.load(Ordering::SeqCst) => {
                    return Ok(());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
        // SAFETY: pipe は接続済みのインスタンス（読み終わりの待ちは handle_client の中で済んでいる）
        unsafe {
            let _ = DisconnectNamedPipe(pipe.0);
        }
    }
    Ok(())
}

/// 1 接続を処理する。要求は 1 行（`info` か `msg`）で、応答を書いたら閉じる。
fn handle_client(h: &OwnedHandle) {
    // パイプの読み書きは File に任せる（閉じるのは OwnedHandle なので、File は forget する）
    // SAFETY: h は接続済みのパイプのハンドル
    let mut f = unsafe { std::fs::File::from_raw_handle(h.0.0) };
    let mut req = Vec::new();
    let mut byte = [0u8; 1];
    while req.len() < 64 && !STOP.load(Ordering::SeqCst) {
        match f.read(&mut byte) {
            Ok(1) if byte[0] == b'\n' => break,
            Ok(1) => req.push(byte[0]),
            _ => break,
        }
    }
    let client = client_token_info(h);
    let mut out = String::new();
    match String::from_utf8_lossy(&req).trim() {
        "info" => {
            out.push_str(SELF_INFO.get().map(String::as_str).unwrap_or(""));
            match &client {
                Ok((sid, session)) => {
                    out.push_str(&format!("client_sid: {sid}\n"));
                    match session {
                        Ok(s) => out.push_str(&format!("client_session: {s}\n")),
                        Err(e) => out.push_str(&format!("client_session: error {e}\n")),
                    }
                }
                Err(e) => {
                    out.push_str(&format!("client_sid: error {e}\n"));
                    out.push_str(&format!("client_session: error {e}\n"));
                }
            }
        }
        "msg" => match &client {
            Ok((_, Ok(s))) => out.push_str(&format!("msg_result: {}\n", send_message(*s))),
            Ok((_, Err(e))) | Err(e) => out.push_str(&format!("msg_result: error {e}\n")),
        },
        _ => out.push_str("error: unknown request\n"),
    }
    let _ = f.write_all(out.as_bytes());
    let _ = f.flush();
    std::mem::forget(f);
    // 相手が読み終わるまで待つ（切り離すと読み残しが捨てられるため）。相手が止まっていると戻らないが、
    // このスレッドで待つので、止める指示は待ち受けのスレッドが受け取れる
    // SAFETY: h は接続済みのパイプ
    unsafe {
        let _ = FlushFileBuffers(h.0);
    }
}

/// 接続元を偽装し、そのトークンのユーザーの SID とセッション ID を読む。
///
/// セッションは接続元のプロセスからではなく、トークンから読む（サービスは利用者のプロセスを
/// 開けないため。`ProcessIdToSessionId` はアクセス拒否になる）。トークンを開けなければ `Err`、
/// SID は読めたがセッションを読めなければ、2 つ目に `Err` を入れる。
fn client_token_info(h: &OwnedHandle) -> Result<(String, Result<u32, String>), String> {
    // SAFETY: 偽装したら、結果にかかわらず必ず RevertToSelf する。戻せなければプロセスを止める
    unsafe {
        if let Err(e) = ImpersonateNamedPipeClient(h.0) {
            return Err(win_err("ImpersonateNamedPipeClient", &e));
        }
        let mut token = HANDLE::default();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
        if RevertToSelf().is_err() {
            std::process::abort();
        }
        if let Err(e) = opened {
            return Err(win_err("OpenThreadToken", &e));
        }
        let token = OwnedHandle(token);
        let sid = match token_user_sid(token.0) {
            Ok(sid) => sid.to_sddl(),
            Err(e) => format!("error {e}"),
        };
        Ok((sid, token_session_id(token.0)))
    }
}

/// 接続元のセッションに確認の画面を出し、押されたボタンを返す。
fn send_message(session: u32) -> String {
    let title: Vec<u16> = MSG_TITLE.encode_utf16().collect();
    let text: Vec<u16> = MSG_TEXT.encode_utf16().collect();
    let t = HSTRING::from(MSG_TITLE);
    let m = HSTRING::from(MSG_TEXT);
    let mut resp = MESSAGEBOX_RESULT(0);
    // SAFETY: 文字列は呼び出しのあいだ生きている。長さはバイト数で渡す
    let r = unsafe {
        WTSSendMessageW(
            Some(WTS_CURRENT_SERVER_HANDLE),
            session,
            &t,
            (title.len() * 2) as u32,
            &m,
            (text.len() * 2) as u32,
            MB_YESNO | MB_ICONQUESTION,
            MSG_TIMEOUT_SECS,
            &mut resp,
            true,
        )
    };
    match r {
        Ok(()) => format!("ok response={} session={session}", resp.0),
        Err(e) => format!("error {}", win_err("WTSSendMessageW", &e)),
    }
}

/// 利用者の側から、サービスの状態・PID・アカウントを読む。
pub fn query_service_for_user() -> Result<(SERVICE_STATUS_PROCESS, String), String> {
    let scm = open_scm(SC_MANAGER_CONNECT).map_err(|e| win_err("OpenSCManagerW", &e))?;
    let svc = open_service(&scm, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG)
        .map_err(|e| win_err("OpenServiceW", &e))?;
    let st = query_status(&svc)?;
    let account = query_config(&svc)
        .map(|(_, a)| a)
        .unwrap_or_else(|e| format!("error {e}"));
    Ok((st, account))
}

/// サービスが登録されているか（`verify-clean` 用）。
pub fn service_exists() -> Result<bool, String> {
    let scm = open_scm(SC_MANAGER_CONNECT).map_err(|e| win_err("OpenSCManagerW", &e))?;
    match open_service(&scm, SERVICE_QUERY_STATUS) {
        Ok(_) => Ok(true),
        Err(e) if super::util::is_win32(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(false),
        Err(e) => Err(win_err("OpenServiceW", &e)),
    }
}
