//! ブリッジが、サービスの登録と `%ProgramFiles%` を、管理者だけが書ける所から読む（ADR 0011 の 2）。
//!
//! - サービスの `ImagePath`：SCM（`QueryServiceConfigW`）
//! - `%ProgramFiles%`：`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion` の `ProgramFilesDir`
//!   （環境変数は同じユーザーのコードが変えられるので使わない）

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ, RegGetValueW};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
};
use windows::core::{HSTRING, PCWSTR};

use super::sys::win_err;
use crate::pipe::SERVICE_NAME;
use crate::svcpath::{check_bridge_dir, image_dir};

struct ScHandle(SC_HANDLE);

impl Drop for ScHandle {
    fn drop(&mut self) {
        // SAFETY: 自分が開いたハンドル
        unsafe {
            let _ = CloseServiceHandle(self.0);
        }
    }
}

/// サービス（[`SERVICE_NAME`]）の `ImagePath`。登録されていなければ `Ok(None)`。
pub fn service_image_path() -> Result<Option<String>, String> {
    // SAFETY: ローカルの SCM とサービスを、構成を読む権利だけで開く。1 回目の QueryServiceConfigW は
    // 大きさを得る。2 回目は得た大きさのバッファを渡し、構造体の中のポインタは同じバッファの中を指す
    unsafe {
        let scm = ScHandle(
            OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT)
                .map_err(|e| win_err("OpenSCManagerW", &e))?,
        );
        let svc = match OpenServiceW(scm.0, &HSTRING::from(SERVICE_NAME), SERVICE_QUERY_CONFIG) {
            Ok(h) => ScHandle(h),
            Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Ok(None),
            Err(e) => return Err(win_err("OpenServiceW", &e)),
        };
        let mut needed = 0u32;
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
            .map_err(|e| format!("ImagePath を読めません: {e}"))?;
        Ok(Some(image))
    }
}

/// `%ProgramFiles%`（`HKLM` の `ProgramFilesDir`）。
pub fn program_files_dir() -> Result<String, String> {
    let key = HSTRING::from(r"SOFTWARE\Microsoft\Windows\CurrentVersion");
    let value = HSTRING::from("ProgramFilesDir");
    let mut len = 0u32;
    // SAFETY: 1 回目は大きさ（バイト）を得る。2 回目は得た大きさのバッファを渡す。RRF_RT_REG_SZ は
    // 末尾の NUL を付けて返す
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_SZ,
            None,
            None,
            Some(&mut len),
        )
        .ok()
        .map_err(|e| win_err("RegGetValueW(ProgramFilesDir)", &e))?;
        let mut buf = vec![0u16; (len as usize).div_ceil(2)];
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut core::ffi::c_void),
            Some(&mut len),
        )
        .ok()
        .map_err(|e| win_err("RegGetValueW(ProgramFilesDir)", &e))?;
        let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        String::from_utf16(&buf[..end]).map_err(|_| "ProgramFilesDir を読めません".to_string())
    }
}

/// リンクをたどった実際のパスを、`\\?\` を外した形で返す。
fn real_path(p: &Path) -> Result<String, String> {
    let c = std::fs::canonicalize(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let s = c
        .to_str()
        .ok_or_else(|| format!("{}: パスを文字列にできません", c.display()))?;
    Ok(s.strip_prefix(r"\\?\").unwrap_or(s).to_string())
}

/// サービスモードのブリッジが、自分の置き場所を確かめる（ADR 0011 の 2「ブリッジ自身の確かめ」）。
///
/// サービスが登録されていて、このブリッジのフォルダが、サービスの `ImagePath` のフォルダとも
/// `%ProgramFiles%\serk` とも同じであること。通れば、そのフォルダ（承認ヘルパーを起動する所）を返す。
pub fn verify_bridge_location() -> Result<PathBuf, String> {
    let image = service_image_path()?.ok_or("サービス（serk-agent）が登録されていません")?;
    let image_dir = image_dir(&image)?;
    let pf = program_files_dir()?;
    let exe = std::env::current_exe().map_err(|e| format!("ブリッジのパスを得られません: {e}"))?;
    let own = exe
        .parent()
        .ok_or("ブリッジのフォルダを得られません")?
        .to_path_buf();
    let own_real = real_path(&own)?;
    let image_real = real_path(Path::new(&image_dir))?;
    let pf_real = real_path(Path::new(&pf))?;
    check_bridge_dir(&own_real, &image_real, &pf_real)?;
    Ok(PathBuf::from(own_real))
}
