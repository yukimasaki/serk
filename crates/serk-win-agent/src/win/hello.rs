//! Windows Hello（WinRT）の呼び出し。
//!
//! - [`consent`]：`UserConsentVerifier` で本人確認する（承認ダイアログに文面を出す）
//! - [`key_credential_secret`]：`KeyCredentialManager` の鍵で固定のチャレンジに署名させ、
//!   署名から 32 バイトの値を作る（解錠に使う）。署名のたびに Windows Hello が出る
//! - [`open_existing`]・[`sign`]・[`public_key_spki`]：承認ヘルパーが、登録済みの承認の鍵で
//!   承認の要求に署名させる（サービスモード、ADR 0011）
//!
//! どちらも、確認のウィンドウ（[`super::confirm`]）を Windows Hello のダイアログの親にする。
//! 鍵の作成と署名では、[`HelloForegrounder`] も Windows Hello のダイアログを探して前面に出す
//! （親を指定できない Windows 11 24H2 より前の OS のため。親を指定できる OS でも、後ろに出たときの備え）。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};
use windows::Security::Credentials::UI::{UserConsentVerificationResult, UserConsentVerifier};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::{HANDLE, HWND, WAIT_ABANDONED, WAIT_OBJECT_0};
use windows::Win32::System::Threading::{
    CreateMutexW, INFINITE, ReleaseMutex, WaitForSingleObject,
};
use windows::Win32::System::WinRT::IUserConsentVerifierInterop;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GA_ROOTOWNER, GetAncestor, GetForegroundWindow, IsWindow, SetForegroundWindow,
};
use windows::core::{Array, HSTRING, factory, w};
use windows_future::IAsyncOperation;
use zeroize::{Zeroize, Zeroizing};

use super::sys::{OwnedHandle, win_err};
use super::window_api;
use crate::pipe::key_provision_mutex_name;
use crate::protocol::{DenyReason, ErrorCode};
use crate::service::{Approval, PlatformError};

/// `KeyCredentialManager` に作る鍵の名前（serk 専用の接頭辞にして、ほかのアプリと重ねない）。
pub const KEY_NAME: &str = "serk-win-agent-unlock-v1";
/// 解錠のときに署名させる固定のチャレンジ。RSA PKCS#1 v1.5 の署名は決定的なので、
/// 同じ鍵なら毎回同じ署名になる。
const UNLOCK_CHALLENGE: &[u8] = b"serk-win-agent/unlock-challenge/v1";
/// 署名から DPAPI のエントロピーを作るときの区切り。
const ENTROPY_LABEL: &[u8] = b"serk-win-agent/dpapi-entropy/v1";

fn unavailable(api: &str, e: &windows::core::Error) -> PlatformError {
    PlatformError::new(ErrorCode::HelloUnavailable, win_err(api, e))
}

/// `UserConsentVerifier` で本人確認する。
///
/// ダイアログの親は `owner`（確認のウィンドウ）にする。前面のアプリを親にすると、利用者が
/// 操作していないアプリの上で本人確認を求めてしまうため。`owner` が無いときだけ、親なしの
/// `RequestVerificationAsync` を使う。
pub fn consent(owner: Option<HWND>, message: &str) -> Result<Approval, PlatformError> {
    let msg = HSTRING::from(message);
    let (op, api): (
        Result<IAsyncOperation<UserConsentVerificationResult>, _>,
        &str,
    ) = match owner {
        Some(hwnd) => {
            let r = factory::<UserConsentVerifier, IUserConsentVerifierInterop>().and_then(
                // SAFETY: hwnd は確認のウィンドウで、本人確認が終わるまで閉じない
                |interop| unsafe { interop.RequestVerificationForWindowAsync(hwnd, &msg) },
            );
            (
                r,
                "IUserConsentVerifierInterop::RequestVerificationForWindowAsync",
            )
        }
        None => (
            UserConsentVerifier::RequestVerificationAsync(&msg),
            "UserConsentVerifier::RequestVerificationAsync",
        ),
    };
    let result = op
        .and_then(|op| op.join())
        .map_err(|e| unavailable(api, &e))?;
    match result {
        UserConsentVerificationResult::Verified => Ok(Approval::Approved { timed: false }),
        UserConsentVerificationResult::Canceled => Ok(Approval::Denied(DenyReason::HelloCanceled)),
        UserConsentVerificationResult::RetriesExhausted => {
            Ok(Approval::Denied(DenyReason::HelloFailed))
        }
        UserConsentVerificationResult::DeviceNotPresent => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "Windows Hello のデバイスがありません",
        )),
        UserConsentVerificationResult::NotConfiguredForUser => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "Windows Hello が設定されていません",
        )),
        UserConsentVerificationResult::DisabledByPolicy => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "Windows Hello がポリシーで無効になっています",
        )),
        UserConsentVerificationResult::DeviceBusy => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "Windows Hello のデバイスが使用中です",
        )),
        _ => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "Windows Hello の結果を解釈できません",
        )),
    }
}

/// 既存の鍵の確認（`OpenAsync`）から作成（`RequestCreateAsync`）の完了までを直列化する名前付き mutex。
///
/// 接続ごとのスレッドがあり、エージェントが別プロセスで動くこともあるので、直列化しないと
/// 2 つの要求がともに `NotFound` を受け取り、後から走った `RequestCreateAsync(ReplaceExisting)` が
/// 先に作られた鍵を上書きする。mutex の所有者はスレッドなので、同じプロセスの別スレッドどうしも
/// 直列化できる。
struct KeyProvisionGuard(OwnedHandle);

impl KeyProvisionGuard {
    fn acquire(sid: &str) -> Result<Self, PlatformError> {
        let name = HSTRING::from(key_provision_mutex_name(sid));
        let internal = |m: String| PlatformError::new(ErrorCode::Internal, m);
        // SAFETY: name は呼び出しのあいだ生きている。ハンドルは OwnedHandle が閉じる
        unsafe {
            let h = CreateMutexW(None, false, &name)
                .map_err(|e| internal(win_err("CreateMutexW", &e)))?;
            let h = OwnedHandle(h);
            let w = WaitForSingleObject(h.0, INFINITE);
            // WAIT_ABANDONED は、前の持ち主が解放せずに終わった場合。所有権は得ている
            if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
                Ok(Self(h))
            } else {
                Err(internal(format!("WaitForSingleObject: {:#x}", w.0)))
            }
        }
    }
}

impl Drop for KeyProvisionGuard {
    fn drop(&mut self) {
        let h: HANDLE = self.0.0;
        // SAFETY: acquire で所有権を得た mutex
        unsafe {
            let _ = ReleaseMutex(h);
        }
    }
}

fn key_status_error(api: &str, s: KeyCredentialStatus) -> PlatformError {
    match s {
        KeyCredentialStatus::UserCanceled => PlatformError::denied(DenyReason::HelloCanceled),
        KeyCredentialStatus::UserPrefersPassword => PlatformError {
            message: "Windows Hello の代わりにパスワードが選ばれました".to_string(),
            ..PlatformError::denied(DenyReason::HelloCanceled)
        },
        KeyCredentialStatus::SecurityDeviceLocked => PlatformError::new(
            ErrorCode::HelloUnavailable,
            format!("{api}: セキュリティデバイスがロックされています"),
        ),
        KeyCredentialStatus::NotFound => PlatformError::new(
            ErrorCode::HelloUnavailable,
            format!("{api}: 鍵がありません"),
        ),
        _ => PlatformError::new(
            ErrorCode::HelloUnavailable,
            format!("{api}: 失敗しました（status {}）", s.0),
        ),
    }
}

/// 鍵を開く。無ければ作る（名前付き mutex で直列化する）。戻り値は `(鍵, 新しく作ったか)`。
///
/// Windows 11 24H2 / 25H2 の `0x80098044` を避けるため、鍵は次の順で用意する。
///
/// 1. `OpenAsync` で既存の鍵を探す
/// 2. `NotFound` のときだけ `RequestCreateAsync(ReplaceExisting)` で作る。`FailIfExists` は渡さない
///    （24H2 / 25H2 で `0x80098044` になる）。直前に無いことを確かめているので既存の鍵を消さない
/// 3. 1〜2 は名前付き mutex で直列化する
pub fn open_or_create(
    sid: &str,
    key_name: &str,
    owner: Option<HWND>,
) -> Result<(KeyCredential, bool), PlatformError> {
    let name = HSTRING::from(key_name);
    let window = owner.and_then(window_api::window_id);
    let watch =
        owner.map(|o| Watch::for_owner(o, window.is_some() && window_api::has_create_for_window()));
    let _provision = KeyProvisionGuard::acquire(sid)?;
    let opened = KeyCredentialManager::OpenAsync(&name)
        .and_then(|op| op.join())
        .map_err(|e| unavailable("KeyCredentialManager::OpenAsync", &e))?;
    let open_status = opened
        .Status()
        .map_err(|e| unavailable("KeyCredentialRetrievalResult::Status", &e))?;
    match open_status {
        KeyCredentialStatus::Success => Ok((
            opened
                .Credential()
                .map_err(|e| unavailable("Credential", &e))?,
            false,
        )),
        KeyCredentialStatus::NotFound => {
            let option = KeyCredentialCreationOption::ReplaceExisting;
            let _front = HelloForegrounder::start(watch);
            let for_window =
                window.and_then(|w| window_api::request_create_for_window(w, &name, option));
            let made = match for_window {
                Some(op) => op.and_then(|op| op.join()).map_err(|e| {
                    unavailable("KeyCredentialManager::RequestCreateForWindowAsync", &e)
                })?,
                None => KeyCredentialManager::RequestCreateAsync(&name, option)
                    .and_then(|op| op.join())
                    .map_err(|e| unavailable("KeyCredentialManager::RequestCreateAsync", &e))?,
            };
            let st = made
                .Status()
                .map_err(|e| unavailable("KeyCredentialRetrievalResult::Status", &e))?;
            if st != KeyCredentialStatus::Success {
                return Err(key_status_error("RequestCreateAsync", st));
            }
            Ok((
                made.Credential()
                    .map_err(|e| unavailable("Credential", &e))?,
                true,
            ))
        }
        other => Err(key_status_error("OpenAsync", other)),
    }
}

/// 既存の鍵を `OpenAsync` で開く。無ければ作らずに `hello_unavailable` を返す
/// （承認ヘルパーの鍵は `enroll` が作り、サービスに公開鍵を登録する。ヘルパーが作り直すと、
/// 登録した公開鍵と合わなくなる）。
pub fn open_existing(key_name: &str) -> Result<KeyCredential, PlatformError> {
    let name = HSTRING::from(key_name);
    let opened = KeyCredentialManager::OpenAsync(&name)
        .and_then(|op| op.join())
        .map_err(|e| unavailable("KeyCredentialManager::OpenAsync", &e))?;
    match opened
        .Status()
        .map_err(|e| unavailable("KeyCredentialRetrievalResult::Status", &e))?
    {
        KeyCredentialStatus::Success => opened
            .Credential()
            .map_err(|e| unavailable("Credential", &e)),
        KeyCredentialStatus::NotFound => Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            format!(
                "Windows Hello の鍵 {key_name} がありません。承認の鍵を登録（enroll）してください"
            ),
        )),
        other => Err(key_status_error("OpenAsync", other)),
    }
}

/// 鍵を新しく作り、同じ名前の既存の鍵と置き換える（`RequestCreateAsync(ReplaceExisting)`。`enroll` の作り直し）。
///
/// 先に `DeleteAsync` で消してから作ると、利用者が Windows Hello を取り消したときに、登録した鍵が
/// 無くなったままになる。置き換えなら、作れなかったときに既存の鍵が残る（実機で確かめる。#44）。
pub fn create_replacing(sid: &str, key_name: &str) -> Result<KeyCredential, PlatformError> {
    let _provision = KeyProvisionGuard::acquire(sid)?;
    let made = {
        let _front = HelloForegrounder::start(None);
        KeyCredentialManager::RequestCreateAsync(
            &HSTRING::from(key_name),
            KeyCredentialCreationOption::ReplaceExisting,
        )
        .and_then(|op| op.join())
        .map_err(|e| unavailable("KeyCredentialManager::RequestCreateAsync", &e))?
    };
    let st = made
        .Status()
        .map_err(|e| unavailable("KeyCredentialRetrievalResult::Status", &e))?;
    if st != KeyCredentialStatus::Success {
        return Err(key_status_error("RequestCreateAsync", st));
    }
    made.Credential().map_err(|e| unavailable("Credential", &e))
}

/// 既存の鍵を `OpenAsync` で探す。無いときだけ `Ok(None)`。ほかの失敗（Windows Hello が使えないなど）は
/// `Err` にし、「無い」と取り違えない（`enroll` が、無いとみなして作り直さないため）。
pub fn find_existing(key_name: &str) -> Result<Option<KeyCredential>, PlatformError> {
    let opened = KeyCredentialManager::OpenAsync(&HSTRING::from(key_name))
        .and_then(|op| op.join())
        .map_err(|e| unavailable("KeyCredentialManager::OpenAsync", &e))?;
    match opened
        .Status()
        .map_err(|e| unavailable("KeyCredentialRetrievalResult::Status", &e))?
    {
        KeyCredentialStatus::Success => opened
            .Credential()
            .map(Some)
            .map_err(|e| unavailable("Credential", &e)),
        KeyCredentialStatus::NotFound => Ok(None),
        other => Err(key_status_error("OpenAsync", other)),
    }
}

/// 鍵で `data` に署名させる（Windows Hello が出る）。`owner` は Windows Hello のダイアログの親にする
/// 確認のウィンドウ。署名は RSASSA-PKCS1-v1_5・SHA-256（`data` を SHA-256 で要約したもの）。
pub fn sign(
    credential: &KeyCredential,
    owner: Option<HWND>,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    let window = owner.and_then(window_api::window_id);
    let watch = owner.map(|o| {
        Watch::for_owner(
            o,
            window.is_some() && window_api::has_sign_for_window(credential),
        )
    });
    sign_watching(credential, owner, watch, data)
}

/// [`sign`] の、確認のウィンドウを出さない版（`selftest` から呼ぶ）。開いた Windows Hello の
/// ダイアログが 1 つに決まれば、前面のウィンドウを問わずに前面に出す。前面に出せるのは、
/// このプロセスが前面に出る権利を持つとき（前面のプロセスから起動されたなど）だけ。
#[cfg(feature = "dev-tools")]
pub fn sign_unowned(
    credential: &KeyCredential,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    sign_watching(credential, None, Some(Watch::Any), data)
}

fn sign_watching(
    credential: &KeyCredential,
    owner: Option<HWND>,
    watch: Option<Watch>,
    data: &[u8],
) -> Result<Zeroizing<Vec<u8>>, PlatformError> {
    let window = owner.and_then(window_api::window_id);
    let buffer = CryptographicBuffer::CreateFromByteArray(data)
        .map_err(|e| unavailable("CryptographicBuffer::CreateFromByteArray", &e))?;
    let _front = HelloForegrounder::start(watch);
    let for_window =
        window.and_then(|w| window_api::request_sign_for_window(credential, w, &buffer));
    let signed = match for_window {
        Some(op) => op
            .and_then(|op| op.join())
            .map_err(|e| unavailable("KeyCredential::RequestSignForWindowAsync", &e))?,
        None => credential
            .RequestSignAsync(&buffer)
            .and_then(|op| op.join())
            .map_err(|e| unavailable("KeyCredential::RequestSignAsync", &e))?,
    };
    let st = signed
        .Status()
        .map_err(|e| unavailable("KeyCredentialOperationResult::Status", &e))?;
    if st != KeyCredentialStatus::Success {
        return Err(key_status_error("RequestSignAsync", st));
    }
    let result = signed
        .Result()
        .map_err(|e| unavailable("KeyCredentialOperationResult::Result", &e))?;
    let mut sig = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&result, &mut sig)
        .map_err(|e| unavailable("CryptographicBuffer::CopyToByteArray", &e))?;
    if sig.is_empty() {
        return Err(PlatformError::new(
            ErrorCode::HelloUnavailable,
            "RequestSignAsync: 署名が空です",
        ));
    }
    let out = Zeroizing::new(sig[..].to_vec());
    sig[..].zeroize();
    Ok(out)
}

/// 鍵の公開鍵（SubjectPublicKeyInfo の DER。`RetrievePublicKeyWithDefaultBlobType` の既定の形）。
pub fn public_key_spki(credential: &KeyCredential) -> Result<Vec<u8>, PlatformError> {
    let buffer = credential
        .RetrievePublicKeyWithDefaultBlobType()
        .map_err(|e| unavailable("KeyCredential::RetrievePublicKeyWithDefaultBlobType", &e))?;
    let mut der = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&buffer, &mut der)
        .map_err(|e| unavailable("CryptographicBuffer::CopyToByteArray", &e))?;
    Ok(der[..].to_vec())
}

/// 解錠用の鍵で固定のチャレンジに署名させ、署名から 32 バイトの値を作る。
///
/// 鍵は [`open_or_create`] で用意する。`key_name` は鍵の名前（既定は [`KEY_NAME`]。
/// `--hello-key-name` で変えられる）。`owner` は Windows Hello のダイアログの親にする確認のウィンドウ。
///
/// 戻り値は `(署名から作った値, 鍵を新しく作ったか)`。
pub fn key_credential_secret(
    sid: &str,
    key_name: &str,
    owner: Option<HWND>,
) -> Result<(Zeroizing<[u8; 32]>, bool), PlatformError> {
    let (credential, created) = open_or_create(sid, key_name, owner)?;
    let sig = sign(&credential, owner, UNLOCK_CHALLENGE)?;
    let mut hasher = Sha256::new();
    hasher.update(ENTROPY_LABEL);
    hasher.update(&sig[..]);
    drop(sig);
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&hasher.finalize());
    Ok((out, created))
}

/// Windows Hello のダイアログのウィンドウクラス（公開の仕様ではない。Chromium の
/// `crypto/user_verifying_key_win.cc` と同じ名前を使う）。
const HELLO_DIALOG_CLASS: windows::core::PCWSTR = w!("Credential Dialog Xaml Host");
/// 出てくるのを待つあいだの探す間隔と、その長さ。
const FIRST_POLL: Duration = Duration::from_millis(100);
const FIRST_POLL_FOR: Duration = Duration::from_secs(4);
/// 出たあとも、PIN の打ち直しなどで後ろに回ったときのために探し続ける間隔。
const RETRY_POLL: Duration = Duration::from_millis(500);

/// 鍵の作成・署名のあいだ、Windows Hello のダイアログを探して前面に出す。
///
/// `KeyCredentialManager` のシステムの UI は、Win32 のアプリから親ウィンドウを指定せずに呼ぶと
/// ほかのウィンドウの後ろに出る（Chromium の同じ処理のコメントによる）。親を指定できる OS でも、
/// 後ろに出たときの備えとして同じように探す（前面に出ていれば、前面に出し直しても何も変わらない）。利用者が確認のウィンドウのボタンを押した直後で、
/// エージェントは前面のプロセスなので、`SetForegroundWindow` でほかのプロセスのウィンドウを
/// 前面に出せる。
///
/// ほかのアプリの Windows Hello を前面に出さないよう、次のときだけ前面に出す。
///
/// - 呼び出しの前から開いていたダイアログは除き、新しく開いたダイアログが 1 つに決まる
///   （2 つ以上なら、どれが serk のものか分からないので何もしない）
/// - 親を指定する API の経路では、ダイアログのオーナーが確認のウィンドウのときだけ（[`Watch::Owned`]）
/// - 親を指定できない経路では、初めて見つけた時点で、前面のウィンドウが確認のウィンドウ（利用者がいま承認のボタンを押した
///   もの）か、そのダイアログ自身である。利用者がほかのアプリに移っていたら、そのアプリが開いた
///   ダイアログかもしれないので何もしない（確認のウィンドウを出さない開発用の `selftest` だけは、
///   [`Watch::Any`] でこの条件を外す）
/// - いったん決めたダイアログだけを前面に出し続ける（あとから開いたほかのダイアログは出さない）
///
/// 弱点：ウィンドウクラスの名前は公開の仕様ではないので、OS の更新で変わると何もしなくなる。
/// 確認のウィンドウが前面にあるあいだに、ほかのアプリが裏で Windows Hello を開いたときは
/// 見分けられない（そのときは serk の要求は応答されずに時間切れか取り消しになり、承認されない）。
struct HelloForegrounder {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

/// どのときに、新しく開いたダイアログを serk のものとみなすか。
#[derive(Clone, Copy)]
enum Watch {
    /// 見つけた時点で、前面のウィンドウがこの確認のウィンドウかダイアログ自身のとき
    /// （親を指定できない API の経路）。
    Owner(isize),
    /// ダイアログのオーナーがこの確認のウィンドウのとき（親を指定する API の経路。ほかのアプリの
    /// ダイアログを前面に出さないよう、前面のウィンドウでは決めない）。
    Owned(isize),
    /// 前面のウィンドウを問わない（確認のウィンドウを出さない `selftest` だけ）。
    #[cfg_attr(not(feature = "dev-tools"), allow(dead_code))]
    Any,
}

impl Watch {
    /// `for_window` は、親を指定する API で開くか。
    fn for_owner(hwnd: HWND, for_window: bool) -> Self {
        let h = hwnd.0 as isize;
        if for_window {
            Self::Owned(h)
        } else {
            Self::Owner(h)
        }
    }
}

impl HelloForegrounder {
    /// `watch` が無い（確認のウィンドウが無い）なら何もしない。
    fn start(watch: Option<Watch>) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let thread = watch.and_then(|watch| {
            let stop = Arc::clone(&stop);
            // 呼び出しの前から開いているダイアログ（ほかのアプリのもの）
            let before = hello_dialogs();
            thread::Builder::new()
                .name("serk-hello-foreground".into())
                .spawn(move || foreground_loop(&stop, &before, watch))
                .ok()
        });
        Self { stop, thread }
    }
}

impl Drop for HelloForegrounder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// 開いている Windows Hello のダイアログ（トップレベルのウィンドウ）。
fn hello_dialogs() -> Vec<isize> {
    let mut found = Vec::new();
    let mut after: Option<HWND> = None;
    // SAFETY: クラス名は静的な文字列。列挙するだけ
    while let Ok(hwnd) = unsafe { FindWindowExW(None, after, HELLO_DIALOG_CLASS, None) } {
        if hwnd.is_invalid() || found.len() >= 64 {
            break;
        }
        found.push(hwnd.0 as isize);
        after = Some(hwnd);
    }
    found
}

/// `dialog` のオーナー（たどった一番上）が `owner` か。
fn owned_by(dialog: isize, owner: isize) -> bool {
    let hwnd = HWND(dialog as *mut core::ffi::c_void);
    // SAFETY: ウィンドウのオーナーを読むだけ（閉じていれば null が返る）
    unsafe { GetAncestor(hwnd, GA_ROOTOWNER) }.0 as isize == owner
}

fn foreground_loop(stop: &AtomicBool, before: &[isize], watch: Watch) {
    let started = Instant::now();
    // 前面に出すと決めたダイアログ
    let mut target: Option<isize> = None;
    while !stop.load(Ordering::Acquire) {
        if target.is_none() {
            let new: Vec<isize> = hello_dialogs()
                .into_iter()
                .filter(|h| !before.contains(h))
                .filter(|&h| match watch {
                    // オーナーが確認のウィンドウのものだけを候補にする（ほかのアプリのものは数えない）
                    Watch::Owned(owner) => owned_by(h, owner),
                    Watch::Owner(_) | Watch::Any => true,
                })
                .collect();
            if let [only] = new[..] {
                let ours = match watch {
                    Watch::Owner(owner) => {
                        // SAFETY: 前面のウィンドウを読むだけ
                        let front = unsafe { GetForegroundWindow() }.0 as isize;
                        front == owner || front == only
                    }
                    Watch::Owned(_) | Watch::Any => true,
                };
                if ours {
                    target = Some(only);
                }
            }
        }
        if let Some(h) = target {
            let hwnd = HWND(h as *mut core::ffi::c_void);
            // SAFETY: 決めたダイアログが閉じていれば失敗するだけ
            unsafe {
                if !IsWindow(Some(hwnd)).as_bool() {
                    break;
                }
                let _ = SetForegroundWindow(hwnd);
            }
        }
        let wait = if target.is_some() || started.elapsed() >= FIRST_POLL_FOR {
            RETRY_POLL
        } else {
            FIRST_POLL
        };
        thread::sleep(wait);
    }
}
