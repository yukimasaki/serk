//! Win32 の小さな部品（エラーの整形、トークンと SID、セキュリティ記述子）。

use std::ffi::c_void;

use windows::Win32::Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    EqualSid, GetTokenInformation, PSECURITY_DESCRIPTOR, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows::core::{HSTRING, PCWSTR, PWSTR};

/// HRESULT を `0x80098044` の形にする。
pub fn hresult_hex(e: &windows::core::Error) -> String {
    format!("0x{:08X}", e.code().0 as u32)
}

/// Win32 / WinRT のエラーを、API 名と HRESULT の文にする（入力の中身は含めない）。
pub fn win_err(context: &str, e: &windows::core::Error) -> String {
    format!("{context}: {} ({})", hresult_hex(e), e.message())
}

/// 閉じ忘れないためのハンドルの持ち手。
pub struct OwnedHandle(pub HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: このハンドルは自分が開いたもので、ほかで閉じていない
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// `TOKEN_USER` を保持するバッファ。SID はこのバッファの中を指す。
pub struct TokenUserBuf(Vec<u64>);

impl TokenUserBuf {
    pub fn user_sid(&self) -> PSID {
        // SAFETY: バッファは GetTokenInformation(TokenUser) が書いた TOKEN_USER を先頭に持つ
        unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
    }

    /// 同じユーザーか。
    pub fn same_user(&self, other: &TokenUserBuf) -> bool {
        // SAFETY: どちらの SID も、生きているバッファの中を指す
        unsafe { EqualSid(self.user_sid(), other.user_sid()).is_ok() }
    }

    pub fn sid_string(&self) -> Result<String, String> {
        sid_to_string(self.user_sid())
    }
}

/// トークンから `TOKEN_USER` を読む。
pub fn token_user(token: HANDLE) -> Result<TokenUserBuf, String> {
    // SAFETY: token は TOKEN_QUERY で開いたトークン。バッファは返された長さで確保する
    unsafe {
        let mut len = 0u32;
        // 1 回目はサイズを得るために失敗させる
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        if len == 0 {
            return Err("GetTokenInformation: empty".into());
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            len,
            &mut len,
        )
        .map_err(|e| win_err("GetTokenInformation", &e))?;
        Ok(TokenUserBuf(buf))
    }
}

/// 現在のプロセスのユーザー。
pub fn current_user() -> Result<TokenUserBuf, String> {
    // SAFETY: 自プロセスのトークンを開き、読み終えたら閉じる
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| win_err("OpenProcessToken", &e))?;
        let token = OwnedHandle(token);
        token_user(token.0)
    }
}

/// 現在のユーザーの SID 文字列。
pub fn current_user_sid_string() -> Result<String, String> {
    current_user()?.sid_string()
}

fn sid_to_string(sid: PSID) -> Result<String, String> {
    // SAFETY: sid は有効な SID。返された文字列は LocalFree で解放する
    unsafe {
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut s).map_err(|e| win_err("ConvertSidToStringSidW", &e))?;
        let out = s.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        out
    }
}

/// SDDL から作ったセキュリティ記述子。破棄時に `LocalFree` する。
pub struct SecurityDescriptor(pub PSECURITY_DESCRIPTOR);

// セキュリティ記述子は作ったあと読むだけなので、スレッドをまたいで共有してよい
unsafe impl Send for SecurityDescriptor {}
unsafe impl Sync for SecurityDescriptor {}

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = HSTRING::from(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: wide は NUL 終端の UTF-16。作られた記述子は Drop で解放する
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                PCWSTR(wide.as_ptr()),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )
            .map_err(|e| win_err("ConvertStringSecurityDescriptorToSecurityDescriptorW", &e))?;
        }
        Ok(Self(sd))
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
