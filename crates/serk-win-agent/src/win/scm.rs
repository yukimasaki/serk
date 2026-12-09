//! ブリッジが、サービスの登録と `%ProgramFiles%` を、管理者だけが書ける所から読む（ADR 0011 の 2）。
//!
//! - サービスの `ImagePath`：SCM（`QueryServiceConfigW`）
//! - `%ProgramFiles%\serk`：`service install` と同じ `svcdir::install_dir`（`SHGetKnownFolderPath`。
//!   環境変数は同じユーザーのコードが変えられるので使わない）

use std::path::{Path, PathBuf};

use windows::Win32::Foundation::ERROR_SERVICE_DOES_NOT_EXIST;
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    SC_HANDLE, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
};
use windows::core::{HSTRING, PCWSTR};

use super::svcdir::{install_dir, verify_install};
use super::sys::win_err;
use crate::approver::APPROVER_EXE;
use crate::pipe::SERVICE_NAME;
use crate::svcpath::{check_bridge_dir, image_dir};

/// ブリッジの実行ファイルの名前（`svcdata::INSTALL_FILES` の 1 つ）。
const BRIDGE_EXE: &str = "serk-wsl-bridge.exe";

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
/// `%ProgramFiles%\serk`（`service install` と同じ [`install_dir`]）とも同じであること。そのフォルダと、
/// ブリッジ・承認ヘルパーの実行ファイルが、`service install` と同じ規則（[`verify_install`]。管理者だけが
/// 書ける）を満たすこと。通れば、そのフォルダ（承認ヘルパーを起動する所）を返す。
pub fn verify_bridge_location() -> Result<PathBuf, String> {
    let image = service_image_path()?.ok_or("サービス（serk-agent）が登録されていません")?;
    let image_dir = image_dir(&image)?;
    let exe = std::env::current_exe().map_err(|e| format!("ブリッジのパスを得られません: {e}"))?;
    let own = exe
        .parent()
        .ok_or("ブリッジのフォルダを得られません")?
        .to_path_buf();
    let own_real = real_path(&own)?;
    let image_real = real_path(Path::new(&image_dir))?;
    let expected_real = real_path(&install_dir()?)?;
    check_bridge_dir(&own_real, &image_real, &expected_real)?;
    let dir = PathBuf::from(own_real);
    // フォルダと、起動している・このあと起動する実行ファイルが、利用者に書き換えられないこと
    if !verify_install(&dir, true)? {
        return Err(format!("{} が見つかりません", dir.display()));
    }
    for name in [BRIDGE_EXE, APPROVER_EXE] {
        if !verify_install(&dir.join(name), false)? {
            return Err(format!("{name} が {} にありません", dir.display()));
        }
    }
    // 起動している実行ファイル自身（ブリッジのほか、ブラウザ拡張のホスト。ADR 0014 の 6）
    let own_name = exe.file_name().ok_or("実行ファイルの名前を得られません")?;
    if !verify_install(&dir.join(own_name), false)? {
        return Err(format!(
            "{} が {} にありません",
            own_name.to_string_lossy(),
            dir.display()
        ));
    }
    Ok(dir)
}
