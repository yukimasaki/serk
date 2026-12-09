//! サービス `serk-agent` を SCM で操作する部品（開く・状態を読む・止める・起動し直す）。
//!
//! 開発用の `service install`・`uninstall`（`dev-tools`）と、登録を書き直した `enroll` が使う。

use std::time::{Duration, Instant};

use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, DeleteService, OpenSCManagerW, OpenServiceW,
    QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, StartServiceW,
};
use windows::core::{HSTRING, PCWSTR};

use super::sys::{is_win32, win_err};
use crate::pipe::SERVICE_NAME;

pub const DELETE: u32 = 0x0001_0000;
const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
const ERROR_SERVICE_NOT_ACTIVE: u32 = 1062;
pub const ERROR_SERVICE_EXISTS: u32 = 1073;

/// SCM のハンドル。
pub struct ScHandle(pub SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 自分が開いたハンドル
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

pub fn open_scm(access: u32) -> Result<ScHandle, String> {
    // SAFETY: ローカルの SCM を開く
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access) }
        .map(ScHandle)
        .map_err(|e| win_err("OpenSCManagerW", &e))
}

/// サービスを開く。登録されていなければ `Ok(None)`。
pub fn open_service(scm: &ScHandle, access: u32) -> Result<Option<ScHandle>, String> {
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

pub fn wait_state(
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

pub fn stop_and_delete(svc: &ScHandle) -> Result<(), String> {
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

/// サービスが SCM に登録されているか（`OpenServiceW`）。
///
/// `NT SERVICE\serk-agent` の名前を引けるか（`LookupAccountName`）では決めない。サービスを消したあとも、
/// 仮想アカウントの名前は引けることがある（#44 の実機の片付けで、`sc query` が 1060 を返し、レジストリの
/// キーも無いのに引けた）。
pub fn is_registered() -> Result<bool, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    Ok(open_service(&scm, SERVICE_QUERY_STATUS)?.is_some())
}

/// サービスを起動し直す（覚えている利用者の状態を、ファイルから読み直させる）。登録されていなければ何もしない。
///
/// 止まっているときは、`start_if_stopped` なら起動し、そうでなければ何もしない（管理者が止めていた
/// サービスを、登録し直しのついでに起動しない。前の起動し直しが途中で止まったときだけ起動する）。
/// 起動し直したか起動したら `Ok(true)`。
pub fn restart(start_if_stopped: bool) -> Result<bool, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let Some(svc) = open_service(&scm, SERVICE_STOP | SERVICE_START | SERVICE_QUERY_STATUS)? else {
        return Ok(false);
    };
    let stopped = query_status(&svc)?.dwCurrentState == SERVICE_STOPPED;
    if stopped && !start_if_stopped {
        return Ok(false);
    }
    if !stopped {
        let mut st = SERVICE_STATUS::default();
        // SAFETY: svc は SERVICE_STOP で開いたサービス
        match unsafe { ControlService(svc.0, SERVICE_CONTROL_STOP, &mut st) } {
            Ok(()) => {}
            Err(e) if is_win32(&e, ERROR_SERVICE_NOT_ACTIVE) => {}
            Err(e) => return Err(win_err("ControlService", &e)),
        }
        if wait_state(&svc, SERVICE_STOPPED, Duration::from_secs(30))?.dwCurrentState
            != SERVICE_STOPPED
        {
            return Err("サービスが 30 秒で止まりません".into());
        }
    }
    // SAFETY: svc は SERVICE_START で開いたサービス
    unsafe { StartServiceW(svc.0, None) }.map_err(|e| win_err("StartServiceW", &e))?;
    let st = wait_state(&svc, SERVICE_RUNNING, Duration::from_secs(60))?;
    if st.dwCurrentState != SERVICE_RUNNING {
        return Err(format!(
            "サービスが起動しません（終了コード {}。理由はイベントログのアプリケーション、ソース {SERVICE_NAME}）",
            st.dwWin32ExitCode
        ));
    }
    Ok(true)
}
