//! サービスモード（ADR 0011）の登録と削除：`serk-win-agent.exe service install` / `uninstall`（昇格して流す）。
//!
//! 開発と実機の確かめのための登録（`dev-tools` の feature のときだけ入る）。配布するときは MSI が同じことをし、
//! MSI で入れたサービスをこのコマンドで消すと、MSI の記録と食い違う（#44）。
//!
//! 写す元の exe は確かめない（開発用）。利用者も書けるフォルダから流すと、写す前に差し替えられるので、
//! そのときは警告を出す。
//! `install` がすること：
//!
//! 1. `%ProgramFiles%\serk\` を、SYSTEM・Administrators・TrustedInstaller だけが書けるフォルダとして作り
//!    （既にあれば確かめるだけ）、この実行ファイルと同じフォルダの `serk-win-agent.exe`・`serk-wsl-bridge.exe`・
//!    `serk-approver.exe` を写す（承認ヘルパーが無ければ写さずに知らせる）。写したファイルも確かめる
//! 2. サービス `serk-agent` を `NT SERVICE\serk-agent` で、自動起動として登録し、イベントログのソース
//!    `serk-agent`（Application）を、サービスの exe の message table で登録する
//! 3. `%ProgramData%\serk\` と `agent\` を、サービス・SYSTEM・Administrators だけのフォルダとして作る
//!    （既にあれば確かめる。確かめに通らなければ止まり、中身は消さない）
//! 4. サービスを起動し、動き出したことを確かめる
//!
//! `uninstall` は、`ImagePath` とアカウントが `install` の登録と同じサービスだけを止めて消し、
//! `%ProgramFiles%\serk\` から `install` が写したファイルとイベントログのソースの登録を消す。`%ProgramData%\serk\` は消さない
//! （預けた鍵があるため。消すかは管理者が決める）。

use std::path::Path;
use std::process::ExitCode;
use std::time::Duration;

use windows::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_EXPAND_SZ, REG_OPTION_NON_VOLATILE,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegSetValueExW,
};
use windows::Win32::System::Services::{
    CreateServiceW, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SERVICE_ALL_ACCESS,
    SERVICE_AUTO_START, SERVICE_ERROR_NORMAL, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_STOP, SERVICE_WIN32_OWN_PROCESS, StartServiceW,
};
use windows::core::{HSTRING, PCWSTR};

use super::svcctl::{
    DELETE, ERROR_SERVICE_EXISTS, ScHandle, open_scm, open_service, query_config, stop_and_delete,
    wait_state,
};
use super::svcdir;
use super::sys::{is_elevated, is_win32, lookup_account_sid, win_err};
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_NAME};
use crate::svcdata::{AGENT_EXE, EVENT_SOURCE_KEY, INSTALL_FILES, service_image_path};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const DISPLAY_NAME: &str = "serk agent";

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
    // 開発用なので止めないが、利用者も書けるフォルダの exe は、写す前に差し替えられる
    match svcdir::verify_install(&src_dir, true) {
        Ok(true) => {}
        Ok(false) => {}
        Err(e) => eprintln!(
            "警告: 写す元のフォルダは、管理者以外も書き換えられます（{e}）。開発用のコマンドなので続けます。\
             配布するときは MSI で入れてください"
        ),
    }
    svcdir::create_install_dir(&dir)?;
    for name in INSTALL_FILES {
        svcdir::install_file(&dir, name, &src_dir.join(name))?;
        println!("{} を置きました", dir.join(name).display());
    }
    // WebView2 の確認の窓（#67）のローダー。無ければ、承認ヘルパーは TaskDialog に戻す
    #[cfg(feature = "webview-ui")]
    {
        let loader = crate::webview::LOADER_DLL;
        if src_dir.join(loader).is_file() {
            svcdir::install_file(&dir, loader, &src_dir.join(loader))?;
            println!("{} を置きました", dir.join(loader).display());
        } else {
            eprintln!(
                "警告: {} に {loader} がありません。承認ヘルパーは WebView2 の確認の窓を出せず、TaskDialog に戻します",
                src_dir.display()
            );
        }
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
    let dir = svcdir::install_dir()?;
    register_event_source(&dir.join(AGENT_EXE).display().to_string())?;
    println!("イベントログのソース {SERVICE_NAME} を登録しました");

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
    unregister_event_source()?;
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

/// 開発用の `install` が置きうるファイル（feature `webview-ui` のときは WebView2 のローダーも）。
fn dev_install_files() -> Vec<&'static str> {
    #[allow(unused_mut)]
    let mut files = INSTALL_FILES.to_vec();
    #[cfg(feature = "webview-ui")]
    files.push(crate::webview::LOADER_DLL);
    files
}

/// `install` が写したファイルを消し、空になったフォルダを消す。ほかのファイルがあれば、フォルダは残す。
/// サービスのプロセスが終わるまで実行ファイルを消せないことがあるので、何度か試す。
fn remove_install_files(dir: &Path) -> Result<(), String> {
    if !svcdir::verify_install(dir, true)? {
        println!("{} はありません", dir.display());
        return Ok(());
    }
    for name in dev_install_files() {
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

/// イベントログのソース（Application、[`SERVICE_NAME`]）を、サービスの exe の message table で登録する。
/// 登録が無いと、イベント ビューアーに本文が出ない（#44）。
fn register_event_source(agent_exe: &str) -> Result<(), String> {
    let mut key = HKEY::default();
    // SAFETY: 作ったキーは閉じる。値のバッファは呼び出しのあいだ生きている
    unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(EVENT_SOURCE_KEY),
            None,
            PCWSTR::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
        .ok()
        .map_err(|e| win_err("RegCreateKeyExW", &e))?;
        let file: Vec<u8> = agent_exe
            .encode_utf16()
            .chain(std::iter::once(0))
            .flat_map(u16::to_le_bytes)
            .collect();
        let types = 7u32.to_le_bytes(); // エラー・警告・情報
        let r1 = RegSetValueExW(
            key,
            &HSTRING::from("EventMessageFile"),
            None,
            REG_EXPAND_SZ,
            Some(&file),
        );
        let r2 = RegSetValueExW(
            key,
            &HSTRING::from("TypesSupported"),
            None,
            REG_DWORD,
            Some(&types),
        );
        let _ = RegCloseKey(key);
        r1.ok().map_err(|e| win_err("RegSetValueExW", &e))?;
        r2.ok().map_err(|e| win_err("RegSetValueExW", &e))?;
    }
    Ok(())
}

/// イベントログのソースの登録を消す。無ければ何もしない。
fn unregister_event_source() -> Result<(), String> {
    // SAFETY: 名前は呼び出しのあいだ生きている
    let r = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, &HSTRING::from(EVENT_SOURCE_KEY)) };
    match r.ok() {
        Ok(()) => Ok(()),
        Err(e) if is_win32(&e, ERROR_FILE_NOT_FOUND) => Ok(()),
        Err(e) => Err(win_err("RegDeleteKeyW", &e)),
    }
}
