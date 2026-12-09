//! Win32 の小さな部品（ハンドル、SID、トークン、プロセス、OS の版）。

use std::ffi::c_void;
use std::path::PathBuf;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT,
};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetLengthSid,
    GetSecurityDescriptorControl, GetTokenInformation, LookupAccountNameW,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SE_DACL_PROTECTED, SID_NAME_USE,
    TOKEN_ELEVATION, TOKEN_QUERY, TOKEN_USER, TokenElevation, TokenSessionId, TokenUser,
};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RRF_RT_REG_SZ, RegGetValueW,
};
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

/// Win32 / WinRT のエラーを、API 名と HRESULT の文にする。
pub fn win_err(context: &str, e: &windows::core::Error) -> String {
    format!(
        "{context}: 0x{:08X} ({})",
        e.code().0 as u32,
        e.message().trim()
    )
}

/// 直前の Win32 のエラーを、API 名つきの文にする。
pub fn last_err(context: &str) -> String {
    win_err(context, &windows::core::Error::from_thread())
}

/// HRESULT が Win32 のエラー `code` に当たるか。
pub fn is_win32(e: &windows::core::Error, code: u32) -> bool {
    e.code() == windows::Win32::Foundation::WIN32_ERROR(code).to_hresult()
}

pub const ERROR_ACCESS_DENIED: u32 = 5;

/// 閉じ忘れないためのハンドルの持ち手。
pub struct OwnedHandle(pub HANDLE);

// カーネルのハンドルはプロセスの中で共有でき、どのスレッドから使ってもよい。
// パイプのハンドルを、待ち受けのスレッドと接続を処理するスレッドで共有するために要る
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() && !self.0.0.is_null() {
            // SAFETY: 自分が開いたハンドルで、ほかで閉じていない
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// SID を入れたバッファ。
pub struct SidBuf(Vec<u64>);

impl SidBuf {
    fn from_psid(sid: PSID, len: usize) -> Self {
        let mut buf = vec![0u64; len.div_ceil(8)];
        // SAFETY: sid は len バイトの有効な SID。写し先は len バイト以上ある
        unsafe {
            std::ptr::copy_nonoverlapping(sid.0 as *const u8, buf.as_mut_ptr() as *mut u8, len);
        }
        Self(buf)
    }

    pub fn psid(&self) -> PSID {
        PSID(self.0.as_ptr() as *mut c_void)
    }

    pub fn equals(&self, other: PSID) -> bool {
        // SAFETY: どちらも有効な SID を指す
        unsafe { EqualSid(self.psid(), other).is_ok() }
    }

    pub fn to_sddl(&self) -> String {
        sid_to_string(self.psid())
    }
}

/// SID を `S-1-5-…` の文字列にする。失敗したらエラーの文を返す。
pub fn sid_to_string(sid: PSID) -> String {
    // SAFETY: sid は有効な SID。返された文字列は LocalFree で解放する
    unsafe {
        let mut s = PWSTR::null();
        if let Err(e) = ConvertSidToStringSidW(sid, &mut s) {
            return win_err("ConvertSidToStringSidW", &e);
        }
        let out = s.to_string().unwrap_or_else(|e| e.to_string());
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        out
    }
}

/// アカウントの名前（例：`NT SERVICE\serk-probe`）から SID を引く。
pub fn lookup_account_sid(name: &str) -> Result<SidBuf, String> {
    let wide = HSTRING::from(name);
    let mut sid_len = 0u32;
    let mut dom_len = 0u32;
    let mut use_ = SID_NAME_USE::default();
    // SAFETY: 1 回目は大きさを得るために失敗させる。2 回目は得た大きさのバッファを渡す
    unsafe {
        let _ = LookupAccountNameW(
            PCWSTR::null(),
            &wide,
            None,
            &mut sid_len,
            None,
            &mut dom_len,
            &mut use_,
        );
        if sid_len == 0 {
            return Err(last_err("LookupAccountNameW"));
        }
        let mut sid = vec![0u64; (sid_len as usize).div_ceil(8)];
        let mut dom = vec![0u16; dom_len as usize + 1];
        LookupAccountNameW(
            PCWSTR::null(),
            &wide,
            Some(PSID(sid.as_mut_ptr() as *mut c_void)),
            &mut sid_len,
            Some(PWSTR(dom.as_mut_ptr())),
            &mut dom_len,
            &mut use_,
        )
        .map_err(|e| win_err("LookupAccountNameW", &e))?;
        Ok(SidBuf(sid))
    }
}

/// 現在のプロセスのトークン。
fn process_token() -> Result<OwnedHandle, String> {
    // SAFETY: 自プロセスのトークンを開く。閉じるのは OwnedHandle
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| win_err("OpenProcessToken", &e))?;
        Ok(OwnedHandle(token))
    }
}

/// トークンのユーザーの SID。
pub fn token_user_sid(token: HANDLE) -> Result<SidBuf, String> {
    // SAFETY: token は TOKEN_QUERY で開いたトークン。バッファは返された長さで確保する
    unsafe {
        let mut len = 0u32;
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        if len == 0 {
            return Err(last_err("GetTokenInformation(TokenUser)"));
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            len,
            &mut len,
        )
        .map_err(|e| win_err("GetTokenInformation(TokenUser)", &e))?;
        let sid = (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid;
        Ok(SidBuf::from_psid(sid, GetLengthSid(sid) as usize))
    }
}

/// トークンのセッション ID。
///
/// 接続元のセッションは、接続元のプロセスを開かずに、偽装したトークンから読む。仮想アカウントの
/// サービスは利用者のプロセスを開けない（`ProcessIdToSessionId` はアクセス拒否になる）ため。
pub fn token_session_id(token: HANDLE) -> Result<u32, String> {
    let mut session = 0u32;
    let mut len = 0u32;
    // SAFETY: session は u32 の大きさのバッファ。token は TOKEN_QUERY で開いたトークン
    unsafe {
        GetTokenInformation(
            token,
            TokenSessionId,
            Some(&mut session as *mut u32 as *mut c_void),
            size_of::<u32>() as u32,
            &mut len,
        )
        .map_err(|e| win_err("GetTokenInformation(TokenSessionId)", &e))?;
    }
    Ok(session)
}

/// 現在のプロセスのユーザーの SID。
pub fn current_user_sid() -> Result<SidBuf, String> {
    let t = process_token()?;
    token_user_sid(t.0)
}

/// 現在のプロセスが昇格しているか。
pub fn is_elevated() -> Result<bool, String> {
    let t = process_token()?;
    let mut e = TOKEN_ELEVATION::default();
    let mut len = 0u32;
    // SAFETY: e は TOKEN_ELEVATION の大きさのバッファ
    unsafe {
        GetTokenInformation(
            t.0,
            TokenElevation,
            Some(&mut e as *mut _ as *mut c_void),
            size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .map_err(|e| win_err("GetTokenInformation(TokenElevation)", &e))?;
    }
    Ok(e.TokenIsElevated != 0)
}

/// プロセスのセッション ID（そのプロセスを開ける相手にだけ使う）。
pub fn session_of(pid: u32) -> Result<u32, String> {
    let mut s = 0u32;
    // SAFETY: s は呼び出しのあいだ生きている
    unsafe { ProcessIdToSessionId(pid, &mut s) }
        .map_err(|e| win_err("ProcessIdToSessionId", &e))?;
    Ok(s)
}

/// プロセスの実行ファイルの名前（フォルダを除いた名前）。開けなければエラーの文。
pub fn process_image_name(pid: u32) -> Result<String, String> {
    // SAFETY: 開いたハンドルは OwnedHandle が閉じる。バッファの長さを渡す
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
            .map_err(|e| win_err("OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)", &e))?;
        let h = OwnedHandle(h);
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
            .map_err(|e| win_err("QueryFullProcessImageNameW", &e))?;
        let full = String::from_utf16_lossy(&buf[..len as usize]);
        Ok(full.rsplit('\\').next().unwrap_or_default().to_string())
    }
}

fn reg_string(subkey: &str, value: &str) -> Option<String> {
    let mut buf = vec![0u16; 256];
    let mut len = (buf.len() * 2) as u32;
    // SAFETY: バッファの長さ（バイト）を渡す
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(subkey),
            &HSTRING::from(value),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr() as *mut c_void),
            Some(&mut len),
        )
    };
    if rc.is_err() {
        return None;
    }
    let n = (len as usize / 2).min(buf.len());
    Some(
        String::from_utf16_lossy(&buf[..n])
            .trim_end_matches('\0')
            .to_string(),
    )
}

fn reg_dword(subkey: &str, value: &str) -> Option<u32> {
    let mut v = 0u32;
    let mut len = 4u32;
    // SAFETY: v は 4 バイト
    let rc = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(subkey),
            &HSTRING::from(value),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut v as *mut u32 as *mut c_void),
            Some(&mut len),
        )
    };
    rc.is_ok().then_some(v)
}

/// Windows の版（例：`24H2 build 26100.2605`）。
pub fn windows_version() -> String {
    const K: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let display = reg_string(K, "DisplayVersion").unwrap_or_else(|| "?".into());
    let build = reg_string(K, "CurrentBuild").unwrap_or_else(|| "?".into());
    let ubr = reg_dword(K, "UBR")
        .map(|v| v.to_string())
        .unwrap_or_default();
    let product = reg_string(K, "EditionID").unwrap_or_else(|| "?".into());
    format!("{display} build {build}.{ubr}（{product}）")
}

/// いまの時刻（`2026-12-09 10:00:00` の形、端末の時刻）。
pub fn now_text() -> String {
    // SAFETY: 引数なし
    let t = unsafe { GetLocalTime() };
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond
    )
}

/// 結果に書くときの `%ProgramData%\serk-probe` のラベル（実際のパスは書かない）。
pub const INSTALL_DIR_LABEL: &str = r"%ProgramData%\serk-probe";

const SID_SYSTEM: &str = "S-1-5-18";
const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
const ACCESS_DENIED_ACE_TYPE: u8 = 1;
/// 書き込み・削除・DACL と所有者の書き換えに当たる権利（汎用の権利を含む）。
const WRITE_LIKE: u32 =
    0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// `path` が、管理者と SYSTEM だけが書ける状態かを確かめる（install が作ったフォルダと、その中のファイル）。
///
/// - リパースポイント（シンボリックリンク、ジャンクション）ではない
/// - 所有者が Administrators（`BA`）
/// - DACL があり、書き込みに当たる権利を許す ACE は `SY` と `BA` だけ。許可と拒否以外の ACE は無い
/// - `protected` が真なら、DACL の継承を切っている（install が作ったフォルダ）
pub fn verify_admin_only(path: &std::path::Path, protected: bool) -> Result<(), String> {
    use std::os::windows::fs::MetadataExt;
    let meta = std::fs::symlink_metadata(path).map_err(|e| format!("属性を読めない: {e}"))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err("リパースポイントになっている".into());
    }
    let wide = HSTRING::from(path.as_os_str());
    // SAFETY: 返された記述子は LocalFree で解放する。owner と dacl は記述子の中を指す
    unsafe {
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetNamedSecurityInfoW(
            &wide,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            &mut sd,
        );
        if rc.is_err() {
            return Err(format!("GetNamedSecurityInfoW: win32 error {}", rc.0));
        }
        let result = (|| {
            let owner_sid = sid_to_string(owner);
            if owner_sid != SID_ADMINISTRATORS {
                return Err(format!("所有者が Administrators ではない（{owner_sid}）"));
            }
            if protected {
                let mut control = 0u16;
                let mut rev = 0u32;
                GetSecurityDescriptorControl(sd, &mut control, &mut rev)
                    .map_err(|e| win_err("GetSecurityDescriptorControl", &e))?;
                if control & SE_DACL_PROTECTED.0 == 0 {
                    return Err("DACL の継承を切っていない".into());
                }
            }
            if dacl.is_null() {
                return Err("DACL が無い（だれでも書ける）".into());
            }
            for i in 0..u32::from((*dacl).AceCount) {
                let mut ace: *mut c_void = std::ptr::null_mut();
                GetAce(dacl, i, &mut ace).map_err(|e| win_err("GetAce", &e))?;
                let header = &*(ace as *const ACE_HEADER);
                match header.AceType {
                    ACCESS_DENIED_ACE_TYPE => {}
                    ACCESS_ALLOWED_ACE_TYPE => {
                        let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                        if allowed.Mask & WRITE_LIKE != 0 {
                            let sid = PSID(&allowed.SidStart as *const u32 as *mut c_void);
                            let who = sid_to_string(sid);
                            if who != SID_SYSTEM && who != SID_ADMINISTRATORS {
                                return Err(format!(
                                    "SY と BA 以外（{who}）に書き込みを許す ACE がある"
                                ));
                            }
                        }
                    }
                    t => return Err(format!("想定していない種類の ACE がある（{t}）")),
                }
            }
            Ok(())
        })();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        result
    }
}

/// `%ProgramData%\serk-probe`。
pub fn program_data_dir() -> Result<PathBuf, String> {
    let base = std::env::var_os("ProgramData").ok_or("環境変数 ProgramData がありません")?;
    Ok(PathBuf::from(base).join(super::INSTALL_DIR_NAME))
}

/// `f` を別のスレッドで動かし、`secs` 秒で返らなければ `None`。
/// セッション 0 で WinRT を呼んだときに戻らない場合に備える（スレッドはそのまま残る）。
pub fn with_timeout<T: Send + 'static>(
    secs: u64,
    f: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(secs)).ok()
}
