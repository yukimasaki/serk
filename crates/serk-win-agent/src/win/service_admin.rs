//! サービスモード（ADR 0011）の登録と削除：`serk-win-agent.exe service install` / `uninstall`（昇格して流す）。
//!
//! 開発と実機の確かめのための登録。配布の形（MSI か winget か、コード署名）とインストールの流れは #44。
//!
//! `install` がすること：
//!
//! 1. `%ProgramFiles%\serk\` を、SYSTEM・Administrators・TrustedInstaller だけが書けるフォルダとして作り
//!    （既にあれば確かめるだけ）、この実行ファイルと同じフォルダの `serk-win-agent.exe`・`serk-wsl-bridge.exe`・
//!    `serk-approver.exe` を写す（承認ヘルパーが無ければ写さずに知らせる）。写したファイルも確かめる
//! 2. サービス `serk-agent` を `NT SERVICE\serk-agent` で、自動起動として登録する
//! 3. `%ProgramData%\serk\` と `agent\` を、サービス・SYSTEM・Administrators だけのフォルダとして作る
//!    （既にあれば確かめる。確かめに通らなければ止まり、中身は消さない）
//! 4. サービスを起動し、動き出したことを確かめる
//!
//! `uninstall` は、`ImagePath` とアカウントが `install` の登録と同じサービスだけを止めて消し、
//! `%ProgramFiles%\serk\` から `install` が写したファイルを消す。`%ProgramData%\serk\` は消さない
//! （預けた鍵があるため。消すかは管理者が決める）。

use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_CONTROL_STOP, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    StartServiceW,
};
use windows::core::{HSTRING, PCWSTR};

use super::svcdir;
use super::sys::{is_elevated, is_win32, lookup_account_sid, win_err};
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_NAME};
use crate::svcdata::{INSTALL_FILES, service_image_path};

const DELETE: u32 = 0x0001_0000;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
const ERROR_SERVICE_EXISTS: u32 = 1073;
const DISPLAY_NAME: &str = "serk agent";

/// SCM のハンドル。
pub struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 自分が開いたハンドル
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

fn open_scm(access: u32) -> Result<ScHandle, String> {
    // SAFETY: ローカルの SCM を開く
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(ScHandle)
        .map_err(|e| win_err("OpenSCManagerW", &e))
}

/// サービスを開く。登録されていなければ `Ok(None)`。
fn open_service(scm: &ScHandle, access: u32) -> Result<Option<ScHandle>, String> {
    // SAFETY: scm は開いた SCM
    match unsafe { OpenServiceW(scm.0, &HSTRING::from(SERVICE_NAME), access) } {
        Ok(h) => Ok(Some(ScHandle(h))),
        Err(e) if is_win32(&e, ERROR_SERVICE_DOES_NOT_EXIST) => Ok(None),
        Err(e) => Err(win_err("OpenServiceW", &e)),
    }
}

/// サービスの `ImagePath` と、動かすアカウント（`QueryServiceConfigW`）。
pub fn query_config(svc: &ScHandle) -> Result<(String, String), String> {
    let mut needed = 0u32;
    // SAFETY: 1 回目は大きさを得る。2 回目は得た大きさのバッファを渡し、構造体の中のポインタは
    // 同じバッファの中を指す
    unsafe {
        let _ = QueryServiceConfigW(svc.0, None, 0, &mut needed);
        if needed == 0 {
            return Err(win_err(
                "QueryServiceConfigW",
                &windows::core::Error::from_thread(),
            ));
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

fn query_status(svc: &ScHandle) -> Result<SERVICE_STATUS_PROCESS, String> {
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

fn wait_state(
    svc: &ScHandle,
    want: SERVICE_STATUS_CURRENT_STATE,
    wait: Duration,
) -> Result<SERVICE_STATUS_PROCESS, String> {
    let deadline = Instant::now() + wait;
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

fn require_elevated() -> Result<(), String> {
    if is_elevated()? {
        Ok(())
    } else {
        Err("管理者として（昇格して）流してください".into())
    }
}

/// `service install`。
pub fn install() -> ExitCode {
    report(run_install())
}

/// `service uninstall`。
pub fn uninstall() -> ExitCode {
    report(run_uninstall())
}

fn report(r: Result<(), String>) -> ExitCode {
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serk-win-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_install() -> Result<(), String> {
    require_elevated()?;
    let scm = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
    if open_service(&scm, SERVICE_QUERY_CONFIG)?.is_some() {
        return Err(format!(
            "サービス {SERVICE_NAME} は既に登録されています。入れ直すときは、先に service uninstall を流してください"
        ));
    }

    // 1. 実行ファイル。どれかが無ければ、何も変えずに止まる（ブリッジが無いままサービスを登録すると、
    // WSL からつなげなくなり、user モードにも戻らないため。ADR 0011 の 2）
    let dir = svcdir::install_dir()?;
    let src_dir = std::env::current_exe()
        .map_err(|e| format!("この実行ファイルの場所を取れません: {e}"))?
        .parent()
        .ok_or("この実行ファイルのフォルダを取れません")?
        .to_path_buf();
    if src_dir == dir {
        return Err(format!(
            "{} の中からではなく、ビルドした exe のあるフォルダから流してください",
            dir.display()
        ));
    }
    let missing: Vec<&str> = INSTALL_FILES
        .iter()
        .copied()
        .filter(|n| !src_dir.join(n).is_file())
        .collect();
    if !missing.is_empty() {
        return Err(format!(
            "{} に {} がありません",
            src_dir.display(),
            missing.join("・")
        ));
    }
    svcdir::create_install_dir(&dir)?;
    for name in INSTALL_FILES {
        svcdir::install_file(&dir, name, &src_dir.join(name))?;
        println!("{} を置きました", dir.join(name).display());
    }

    // 2. サービスの登録
    let image = service_image_path(&dir.display().to_string());
    // SAFETY: 文字列は呼び出しのあいだ生きている。仮想アカウントなのでパスワードは渡さない
    let created = unsafe {
        CreateServiceW(
            scm.0,
            &HSTRING::from(SERVICE_NAME),
            &HSTRING::from(DISPLAY_NAME),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            &HSTRING::from(image.as_str()),
            PCWSTR::null(),
            None,
            PCWSTR::null(),
            &HSTRING::from(SERVICE_ACCOUNT),
            PCWSTR::null(),
        )
    };
    let svc = match created {
        Ok(h) => ScHandle(h),
        Err(e) if is_win32(&e, ERROR_SERVICE_EXISTS) => {
            return Err(format!("サービス {SERVICE_NAME} は既に登録されています"));
        }
        Err(e) => return Err(win_err("CreateServiceW", &e)),
    };
    println!("サービス {SERVICE_NAME} を {SERVICE_ACCOUNT} で、自動起動として登録しました");

    // 3〜4 で失敗したら、この実行で作ったサービスの登録を取り消す（データのフォルダは残す）
    let finished = prepare_and_start(&svc);
    if let Err(e) = &finished {
        match stop_and_delete(&svc) {
            Ok(()) => println!("失敗したので、サービス {SERVICE_NAME} の登録を取り消しました"),
            Err(d) => println!(
                "サービス {SERVICE_NAME} の登録を取り消せません（{d}）。service uninstall を流してください"
            ),
        }
        return Err(e.clone());
    }
    finished
}

/// データのフォルダを用意してサービスを起動する（`install` の 3〜4）。
fn prepare_and_start(svc: &ScHandle) -> Result<(), String> {
    // 3. データのフォルダ（サービスの SID は、登録したあとで引ける）
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT)?.to_string_sid()?;
    let agent = svcdir::agent_dir()?;
    let root = agent.parent().ok_or("agent のフォルダの親がありません")?;
    svcdir::create_protected_dir(root, &service_sid)
        .map_err(|e| format!("{e}（中身は消していません）"))?;
    svcdir::create_protected_dir(&agent, &service_sid)
        .map_err(|e| format!("{e}（中身は消していません）"))?;
    println!("{} を用意しました", agent.display());

    // 4. 起動
    // SAFETY: svc は SERVICE_ALL_ACCESS で開いたサービス
    unsafe { StartServiceW(svc.0, None) }.map_err(|e| win_err("StartServiceW", &e))?;
    let st = wait_state(svc, SERVICE_RUNNING, Duration::from_secs(60))?;
    if st.dwCurrentState != SERVICE_RUNNING {
        return Err(format!(
            "サービスが起動しません（終了コード {}。理由はイベントログのアプリケーション、ソース {SERVICE_NAME}）",
            st.dwWin32ExitCode
        ));
    }
    println!("サービスが起動しました（PID {}）", st.dwProcessId);
    Ok(())
}

fn run_uninstall() -> Result<(), String> {
    require_elevated()?;
    let dir = svcdir::install_dir()?;
    // 配置先の exe から流すと、サービスを消したあとで自分自身を消せずに止まり、ブリッジと承認ヘルパーも
    // 残る。サービスを止める前に断る
    if running_from(&dir)? {
        return Err(format!(
            "{} の中の exe からは流せません。ビルドしたフォルダなど、別のコピーの serk-win-agent.exe から流してください",
            dir.display()
        ));
    }
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    match open_service(
        &scm,
        SERVICE_STOP | SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | DELETE,
    )? {
        None => println!("サービス {SERVICE_NAME} は登録されていません"),
        Some(svc) => {
            let (image, account) = query_config(&svc)?;
            let expected = service_image_path(&dir.display().to_string());
            if !image.eq_ignore_ascii_case(&expected)
                || !account.eq_ignore_ascii_case(SERVICE_ACCOUNT)
            {
                return Err(format!(
                    "サービス {SERVICE_NAME} の ImagePath かアカウントが service install の登録と違うので、止めも消しもしません（{image}、{account}）"
                ));
            }
            stop_and_delete(&svc)?;
            println!("サービス {SERVICE_NAME} を止めて削除しました");
        }
    }
    remove_install_files(&dir)?;
    let agent = svcdir::agent_dir()?;
    if let Some(root) = agent.parent().filter(|r| r.exists()) {
        println!(
            "{} は消していません（預けた鍵があります。要らなければ管理者が消してください）",
            root.display()
        );
    }
    Ok(())
}

/// この実行ファイルが `dir` の中にあるか（大文字と小文字、リンクの違いを除いて比べる）。
fn running_from(dir: &Path) -> Result<bool, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("この実行ファイルの場所を取れません: {e}"))?;
    let exe = std::fs::canonicalize(&exe).unwrap_or(exe);
    let Some(parent) = exe.parent() else {
        return Ok(false);
    };
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    Ok(parent
        .as_os_str()
        .to_string_lossy()
        .eq_ignore_ascii_case(&dir.as_os_str().to_string_lossy()))
}

fn stop_and_delete(svc: &ScHandle) -> Result<(), String> {
    let mut st = SERVICE_STATUS::default();
    // SAFETY: svc は SERVICE_STOP で開いたサービス
    match unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } {
        Ok(()) => {}
        Err(e) if is_win32(&e, ERROR_SERVICE_NOT_ACTIVE) => {}
        Err(e) => return Err(win_err("ControlService", &e)),
    }
    let st = wait_state(svc, SERVICE_STOPPED, Duration::from_secs(30))?;
    if st.dwCurrentState != SERVICE_STOPPED {
        return Err("サービスが 30 秒で止まりません。削除していません".into());
    }
    // SAFETY: svc は DELETE で開いたサービス
    unsafe { DeleteService(svc.0) }.map_err(|e| win_err("DeleteService", &e))
}

/// `install` が写したファイルを消し、空になったフォルダを消す。ほかのファイルがあれば、フォルダは残す。
/// サービスのプロセスが終わるまで実行ファイルを消せないことがあるので、何度か試す。
fn remove_install_files(dir: &Path) -> Result<(), String> {
    if !svcdir::verify_install(dir, true)? {
        println!("{} はありません", dir.display());
        return Ok(());
    }
    for name in INSTALL_FILES {
        let path = dir.join(name);
        let mut last = None;
        for _ in 0..20 {
            match std::fs::remove_file(&path) {
                Ok(()) => {
                    last = None;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    last = None;
                    break;
                }
                Err(e) => last = Some(e),
            }
            std::thread::sleep(Duration::from_millis(500));
        }
        if let Some(e) = last {
            return Err(format!("{} を消せません: {e}", path.display()));
        }
    }
    match std::fs::remove_dir(dir) {
        Ok(()) => println!("{} を削除しました", dir.display()),
        Err(_) => println!(
            "{} にほかのファイルがあるので、フォルダは残しました",
            dir.display()
        ),
    }
    Ok(())
}
