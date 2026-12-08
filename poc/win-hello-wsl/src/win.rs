//! Win32 / WinRT の呼び出し（Windows のみ）。

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::{FromRawHandle, RawHandle};

use serde_json::{Value, json};
use windows::Security::Credentials::UI::{
    UserConsentVerificationResult, UserConsentVerifier, UserConsentVerifierAvailability,
};
use windows::Security::Credentials::{
    KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::{
    CloseHandle, ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE,
    LocalFree, WAIT_ABANDONED, WAIT_OBJECT_0,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAGS_AND_ATTRIBUTES, PIPE_ACCESS_DUPLEX,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeClientProcessId, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateMutexW, GetCurrentProcess, INFINITE, OpenProcessToken, ReleaseMutex, WaitForSingleObject,
};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
use windows::core::{HSTRING, PCWSTR, PWSTR, factory};
use windows_future::IAsyncOperation;

use crate::protocol::VerifyMode;

/// HRESULT を `0x80098044` の形にする。
pub fn hresult_hex(e: &windows::core::Error) -> String {
    format!("0x{:08X}", e.code().0 as u32)
}

fn win_err(context: &str, e: &windows::core::Error) -> String {
    format!("{context}: {} ({})", hresult_hex(e), e.message())
}

/// 現在のプロセスのトークンからユーザー SID を取り、SID 文字列で返す。
pub fn current_user_sid_string() -> Result<String, String> {
    let token = current_user_token_user()?;
    sid_to_string(token.user_sid())
}

/// `TOKEN_USER` を保持するバッファ。SID はこのバッファの中を指す。
pub struct TokenUserBuf(Vec<u64>);

impl TokenUserBuf {
    pub fn user_sid(&self) -> PSID {
        // SAFETY: バッファは GetTokenInformation(TokenUser) が書いた TOKEN_USER を先頭に持つ
        unsafe { (*(self.0.as_ptr() as *const TOKEN_USER)).User.Sid }
    }
}

pub fn current_user_token_user() -> Result<TokenUserBuf, String> {
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| win_err("OpenProcessToken", &e))?;
        let mut len = 0u32;
        // 1 回目はサイズを得るために失敗させる
        let _ = GetTokenInformation(token, TokenUser, None, 0, &mut len);
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let r = GetTokenInformation(
            token,
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            len,
            &mut len,
        );
        let _ = CloseHandle(token);
        r.map_err(|e| win_err("GetTokenInformation", &e))?;
        Ok(TokenUserBuf(buf))
    }
}

fn sid_to_string(sid: PSID) -> Result<String, String> {
    unsafe {
        let mut s = PWSTR::null();
        ConvertSidToStringSidW(sid, &mut s).map_err(|e| win_err("ConvertSidToStringSidW", &e))?;
        let out = s.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        out
    }
}

/// SDDL から作ったセキュリティ記述子。破棄時に `LocalFree` する。
pub struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

impl SecurityDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self, String> {
        let wide = HSTRING::from(sddl);
        let mut sd = PSECURITY_DESCRIPTOR::default();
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
        unsafe {
            let _ = LocalFree(Some(HLOCAL(self.0.0)));
        }
    }
}

/// Named Pipe の 1 インスタンスを作り、クライアントの接続を待つ。
///
/// `first` が真なら `FILE_FLAG_FIRST_PIPE_INSTANCE` を付け、同名のパイプが既にあれば失敗させる
/// （別プロセスが先に同名パイプを作って待ち受ける「パイプの乗っ取り」を検知するため）。
pub fn accept_pipe(
    name: &str,
    sd: &SecurityDescriptor,
    first: bool,
) -> Result<(File, u32), String> {
    let wide = HSTRING::from(name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    let mut open_mode: FILE_FLAGS_AND_ATTRIBUTES = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let create = |open_mode: FILE_FLAGS_AND_ATTRIBUTES| unsafe {
        let h = CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            64 * 1024,
            64 * 1024,
            0,
            Some(&sa),
        );
        if h == INVALID_HANDLE_VALUE {
            Err(win_err(
                "CreateNamedPipeW",
                &windows::core::Error::from_thread(),
            ))
        } else {
            Ok(h)
        }
    };
    let mut h = create(open_mode)?;
    loop {
        match unsafe { ConnectNamedPipe(h, None) } {
            Ok(()) => break,
            // クライアントが CreateNamedPipe と ConnectNamedPipe の間に繋いだ場合は成功扱い
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => break,
            // クライアントが繋いですぐ切った場合は、このインスタンスだけを捨てて次を待つ。
            // 先に代わりのインスタンスを作ってから閉じ、パイプ名が一瞬でも消えないようにする
            // （消えると、別プロセスが同名のパイプを先に作れてしまう）
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => {
                let next = create(PIPE_ACCESS_DUPLEX);
                unsafe {
                    let _ = CloseHandle(h);
                }
                h = next?;
            }
            Err(e) => {
                unsafe {
                    let _ = CloseHandle(h);
                }
                return Err(win_err("ConnectNamedPipe", &e));
            }
        }
    }
    unsafe {
        let mut client_pid = 0u32;
        let _ = GetNamedPipeClientProcessId(h, &mut client_pid);
        Ok((File::from_raw_handle(h.0 as RawHandle), client_pid))
    }
}

/// 開いたパイプの所有者 SID が現在ユーザーと一致するかを確かめる（ブリッジ側）。
pub fn pipe_owner_is_current_user(handle: RawHandle) -> Result<bool, String> {
    let me = current_user_token_user()?;
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetSecurityInfo(
            HANDLE(handle),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        );
        if rc.is_err() {
            return Err(format!("GetSecurityInfo: win32 error {}", rc.0));
        }
        let same = EqualSid(owner, me.user_sid()).is_ok();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok(same)
    }
}

/// 開いたパイプの所有者と DACL を SDDL 文字列で返す（診断用）。
pub fn pipe_security_sddl(handle: RawHandle) -> Result<String, String> {
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let rc = GetSecurityInfo(
            HANDLE(handle),
            SE_KERNEL_OBJECT,
            info,
            None,
            None,
            None,
            None,
            Some(&mut sd),
        );
        if rc.is_err() {
            return Err(format!("GetSecurityInfo: win32 error {}", rc.0));
        }
        let mut s = PWSTR::null();
        let r = ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut s,
            None,
        );
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        r.map_err(|e| win_err("ConvertSecurityDescriptorToStringSecurityDescriptorW", &e))?;
        let out = s.to_string().map_err(|e| e.to_string());
        let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
        out
    }
}

fn availability_name(a: UserConsentVerifierAvailability) -> &'static str {
    match a {
        UserConsentVerifierAvailability::Available => "available",
        UserConsentVerifierAvailability::DeviceNotPresent => "device_not_present",
        UserConsentVerifierAvailability::NotConfiguredForUser => "not_configured_for_user",
        UserConsentVerifierAvailability::DisabledByPolicy => "disabled_by_policy",
        UserConsentVerifierAvailability::DeviceBusy => "device_busy",
        _ => "unknown",
    }
}

fn verification_name(r: UserConsentVerificationResult) -> &'static str {
    match r {
        UserConsentVerificationResult::Verified => "verified",
        UserConsentVerificationResult::DeviceNotPresent => "device_not_present",
        UserConsentVerificationResult::NotConfiguredForUser => "not_configured_for_user",
        UserConsentVerificationResult::DisabledByPolicy => "disabled_by_policy",
        UserConsentVerificationResult::DeviceBusy => "device_busy",
        UserConsentVerificationResult::RetriesExhausted => "retries_exhausted",
        UserConsentVerificationResult::Canceled => "canceled",
        _ => "unknown",
    }
}

fn key_status_name(s: KeyCredentialStatus) -> &'static str {
    match s {
        KeyCredentialStatus::Success => "success",
        KeyCredentialStatus::UnknownError => "unknown_error",
        KeyCredentialStatus::NotFound => "not_found",
        KeyCredentialStatus::UserCanceled => "user_canceled",
        KeyCredentialStatus::UserPrefersPassword => "user_prefers_password",
        KeyCredentialStatus::CredentialAlreadyExists => "credential_already_exists",
        KeyCredentialStatus::SecurityDeviceLocked => "security_device_locked",
        _ => "unknown",
    }
}

/// `hello_check`：ダイアログを出さずに利用可否だけを返す。
pub fn hello_check() -> Value {
    let key_supported = KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.join())
        .map_err(|e| win_err("KeyCredentialManager::IsSupportedAsync", &e));
    let availability = UserConsentVerifier::CheckAvailabilityAsync()
        .and_then(|op| op.join())
        .map_err(|e| win_err("UserConsentVerifier::CheckAvailabilityAsync", &e));
    json!({
        "key_credential_supported": match &key_supported { Ok(b) => json!(b), Err(_) => Value::Null },
        "key_credential_error": key_supported.err(),
        "consent_availability": match &availability { Ok(a) => json!(availability_name(*a)), Err(_) => Value::Null },
        "consent_error": availability.err(),
    })
}

/// 既存の鍵の確認（`OpenAsync`）から作成（`RequestCreateAsync`）の完了までを直列化する名前付き mutex。
///
/// 接続ごとにスレッドがあり、確認スクリプトはエージェントを別プロセスで起動することもあるので、
/// 直列化しないと 2 つの要求がともに `NotFound` を受け取り、後から走った
/// `RequestCreateAsync(ReplaceExisting)` が先に作られた鍵を上書きする。
/// 名前付き mutex は同じセッションの別プロセスとも共有され、所有者はスレッドなので、
/// 同じプロセスの別スレッドどうしも直列化できる。
struct KeyProvisionGuard(HANDLE);

impl KeyProvisionGuard {
    fn acquire() -> Result<Self, (String, String)> {
        let sid = current_user_sid_string().map_err(|e| ("internal".to_string(), e))?;
        let name = HSTRING::from(format!(r"Local\serk-poc-key-provision-{sid}"));
        unsafe {
            let h = CreateMutexW(None, false, &name)
                .map_err(|e| ("internal".to_string(), win_err("CreateMutexW", &e)))?;
            let w = WaitForSingleObject(h, INFINITE);
            // WAIT_ABANDONED は、前の持ち主が解放せずに終わった場合。所有権は得ている
            if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
                Ok(Self(h))
            } else {
                let _ = CloseHandle(h);
                Err((
                    "internal".to_string(),
                    format!("WaitForSingleObject: {:#x}", w.0),
                ))
            }
        }
    }
}

impl Drop for KeyProvisionGuard {
    fn drop(&mut self) {
        unsafe {
            let _ = ReleaseMutex(self.0);
            let _ = CloseHandle(self.0);
        }
    }
}

/// KeyCredentialManager に作る PoC 用の鍵の名前。
pub const KEY_NAME: &str = "serk-poc";

/// `hello_verify`：Windows Hello のダイアログを出して本人確認する。
pub fn hello_verify(mode: VerifyMode, message: &str) -> Result<Value, (String, String)> {
    match mode {
        VerifyMode::Consent => consent_verify(message),
        VerifyMode::Key => key_verify(),
    }
}

fn consent_verify(message: &str) -> Result<Value, (String, String)> {
    let msg = HSTRING::from(message);
    // デスクトップアプリから素の RequestVerificationAsync を呼ぶと、ダイアログが前面に出ないことがある。
    // 前面のウィンドウを親にできるなら interop の ForWindow 版を使う。
    let hwnd = unsafe { GetForegroundWindow() };
    let (op, api): (
        Result<IAsyncOperation<UserConsentVerificationResult>, _>,
        &str,
    ) = if hwnd.is_invalid() {
        (
            UserConsentVerifier::RequestVerificationAsync(&msg),
            "RequestVerificationAsync",
        )
    } else {
        let r = factory::<UserConsentVerifier, IUserConsentVerifierInterop>()
            .and_then(|interop| unsafe { interop.RequestVerificationForWindowAsync(hwnd, &msg) });
        (
            r,
            "IUserConsentVerifierInterop::RequestVerificationForWindowAsync",
        )
    };
    let result = op
        .and_then(|op| op.join())
        .map_err(|e| ("winrt_error".to_string(), win_err(api, &e)))?;
    Ok(json!({
        "mode": "consent",
        "api": api,
        "result": verification_name(result),
        "verified": result == UserConsentVerificationResult::Verified,
    }))
}

/// Windows 11 24H2 / 25H2 の `0x80098044` 回避込みの鍵方式。
///
/// 1. `OpenAsync` で既存の鍵を探す
/// 2. 無い（`NotFound`）ときだけ `RequestCreateAsync(ReplaceExisting)` で作る。
///    `FailIfExists` を渡すと 24H2 / 25H2 で `0x80098044` になるため使わない。
///    事前に存在しないことを確かめているので `ReplaceExisting` でも既存鍵を消さない
/// 3. ランダムなチャレンジに `RequestSignAsync` で署名させる（ここで Windows Hello が出る）
fn key_verify() -> Result<Value, (String, String)> {
    let name = HSTRING::from(KEY_NAME);
    let winrt = |api: &str, e: windows::core::Error| ("winrt_error".to_string(), win_err(api, &e));

    // 確認から作成の完了までロックを持つ。署名（RequestSignAsync）はロックの外で行う
    let provision = KeyProvisionGuard::acquire()?;
    let opened = KeyCredentialManager::OpenAsync(&name)
        .and_then(|op| op.join())
        .map_err(|e| winrt("KeyCredentialManager::OpenAsync", e))?;
    let open_status = opened.Status().map_err(|e| winrt("Status", e))?;

    let (credential, created) = match open_status {
        KeyCredentialStatus::Success => (
            opened.Credential().map_err(|e| winrt("Credential", e))?,
            false,
        ),
        KeyCredentialStatus::NotFound => {
            let made = KeyCredentialManager::RequestCreateAsync(
                &name,
                KeyCredentialCreationOption::ReplaceExisting,
            )
            .and_then(|op| op.join())
            .map_err(|e| winrt("KeyCredentialManager::RequestCreateAsync", e))?;
            let st = made.Status().map_err(|e| winrt("Status", e))?;
            if st != KeyCredentialStatus::Success {
                return Err((
                    "hello_failed".into(),
                    format!("RequestCreateAsync: {}", key_status_name(st)),
                ));
            }
            (made.Credential().map_err(|e| winrt("Credential", e))?, true)
        }
        other => {
            return Err((
                "hello_failed".into(),
                format!("OpenAsync: {}", key_status_name(other)),
            ));
        }
    };
    drop(provision);

    let challenge =
        CryptographicBuffer::GenerateRandom(32).map_err(|e| winrt("GenerateRandom", e))?;
    let signed = credential
        .RequestSignAsync(&challenge)
        .and_then(|op| op.join())
        .map_err(|e| winrt("KeyCredential::RequestSignAsync", e))?;
    let st = signed.Status().map_err(|e| winrt("Status", e))?;
    let sig_len = signed.Result().and_then(|b| b.Length()).unwrap_or(0);
    Ok(json!({
        "mode": "key",
        "key_name": KEY_NAME,
        "open_status": key_status_name(open_status),
        "created": created,
        "sign_status": key_status_name(st),
        "signature_bytes": sig_len,
        "verified": st == KeyCredentialStatus::Success,
    }))
}

/// `key_delete`：PoC 用の鍵を消す。鍵が無ければ `deleted: false` を返す。
pub fn key_delete() -> Result<Value, (String, String)> {
    let name = HSTRING::from(KEY_NAME);
    // 作成の途中で消さないよう、同じロックを取る
    let _provision = KeyProvisionGuard::acquire()?;
    match KeyCredentialManager::DeleteAsync(&name).and_then(|op| op.join()) {
        Ok(()) => Ok(json!({"key_name": KEY_NAME, "deleted": true})),
        // NTE_NO_KEY・NTE_BAD_KEYSET・ERROR_NOT_FOUND は「元から無い」とみなす
        Err(e) if matches!(e.code().0 as u32, 0x8009_000D | 0x8009_0016 | 0x8007_0490) => {
            Ok(json!({"key_name": KEY_NAME, "deleted": false, "note": hresult_hex(&e)}))
        }
        Err(e) => Err((
            "winrt_error".into(),
            win_err("KeyCredentialManager::DeleteAsync", &e),
        )),
    }
}
