//! 親ウィンドウを指定して Windows Hello の鍵を作る・署名させる WinRT の API と、
//! HWND から `Windows.UI.WindowId` を得る関数。
//!
//! `KeyCredentialManager.RequestCreateForWindowAsync` と `KeyCredential.RequestSignForWindowAsync` は
//! Windows 11 24H2（build 26100）で足された API で、`windows` クレート 0.101 の生成元の
//! メタデータには入っていない。そこで、Windows SDK 10.0.28000 の
//! `Windows.Foundation.UniversalApiContract.winmd` から `windows-bindgen` 0.101 で生成した定義のうち、
//! 次の 2 つのインターフェースだけをここに写した（型は `windows` クレートのものを使う）。
//!
//! - `IKeyCredentialManagerCreateWithWindowStatics`（`KeyCredentialManager` の静的メソッド）
//! - `IKeyCredentialWithWindow`（`KeyCredential` が実装する）
//!
//! 古い OS では、どちらもインターフェースを取り出す時点で失敗する。呼び出し側は、そのときに
//! 親ウィンドウを取らない従来の API に戻す。

// vtable のフィールド名は、生成した定義（WinRT のメソッド名）のまま残す
#![allow(non_snake_case)]

use std::sync::OnceLock;

use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialOperationResult,
    KeyCredentialRetrievalResult,
};
use windows::Storage::Streams::IBuffer;
use windows::UI::WindowId;
use windows::Win32::Foundation::HWND;
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::core::{HRESULT, HSTRING, Interface, factory, s, w};
use windows_future::IAsyncOperation;

windows::core::imp::define_winrt_interface!(
    IKeyCredentialManagerCreateWithWindowStatics,
    IKeyCredentialManagerCreateWithWindowStatics_Vtbl,
    0x30b1b9c9_61ef_43e8_88ac_cc433b38d1a6
);
#[repr(C)]
#[doc(hidden)]
pub struct IKeyCredentialManagerCreateWithWindowStatics_Vtbl {
    pub base__: windows::core::IInspectable_Vtbl,
    pub RequestCreateForWindowAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        WindowId,
        *mut core::ffi::c_void,
        KeyCredentialCreationOption,
        *mut *mut core::ffi::c_void,
    ) -> HRESULT,
}

windows::core::imp::define_winrt_interface!(
    IKeyCredentialWithWindow,
    IKeyCredentialWithWindow_Vtbl,
    0x050deb3b_b19c_4635_9df6_5650d66c62b1
);
#[repr(C)]
#[doc(hidden)]
pub struct IKeyCredentialWithWindow_Vtbl {
    pub base__: windows::core::IInspectable_Vtbl,
    pub RequestSignForWindowAsync: unsafe extern "system" fn(
        *mut core::ffi::c_void,
        WindowId,
        *mut core::ffi::c_void,
        *mut *mut core::ffi::c_void,
    ) -> HRESULT,
}

/// この OS に `KeyCredentialManager.RequestCreateForWindowAsync` があるか。
pub fn has_create_for_window() -> bool {
    factory::<KeyCredentialManager, IKeyCredentialManagerCreateWithWindowStatics>().is_ok()
}

/// この鍵で `KeyCredential.RequestSignForWindowAsync` を呼べるか。
pub fn has_sign_for_window(credential: &KeyCredential) -> bool {
    credential.cast::<IKeyCredentialWithWindow>().is_ok()
}

/// `KeyCredentialManager.RequestCreateForWindowAsync` を始める。
///
/// 外側の `None` は、この OS に API が無い（従来の `RequestCreateAsync` を使う）。
pub fn request_create_for_window(
    window: WindowId,
    name: &HSTRING,
    option: KeyCredentialCreationOption,
) -> Option<windows::core::Result<IAsyncOperation<KeyCredentialRetrievalResult>>> {
    let statics =
        factory::<KeyCredentialManager, IKeyCredentialManagerCreateWithWindowStatics>().ok()?;
    let mut result = core::ptr::null_mut();
    // SAFETY: 生成された vtable の並びどおりに呼ぶ。name は呼び出しのあいだ生きている。
    // 戻り値は所有権つきのポインタで、from_raw で受け取る
    let r = unsafe {
        (Interface::vtable(&statics).RequestCreateForWindowAsync)(
            Interface::as_raw(&statics),
            window,
            core::mem::transmute_copy(name),
            option,
            &mut result,
        )
    };
    Some(r.ok().map(|()| {
        // SAFETY: 成功したので result は IAsyncOperation の参照を 1 つ持つ
        unsafe { IAsyncOperation::from_raw(result) }
    }))
}

/// `KeyCredential.RequestSignForWindowAsync` を始める。
///
/// 外側の `None` は、この OS に API が無い（従来の `RequestSignAsync` を使う）。
pub fn request_sign_for_window(
    credential: &KeyCredential,
    window: WindowId,
    data: &IBuffer,
) -> Option<windows::core::Result<IAsyncOperation<KeyCredentialOperationResult>>> {
    let with_window: IKeyCredentialWithWindow = credential.cast().ok()?;
    let mut result = core::ptr::null_mut();
    // SAFETY: 生成された vtable の並びどおりに呼ぶ。data は呼び出しのあいだ生きている
    let r = unsafe {
        (Interface::vtable(&with_window).RequestSignForWindowAsync)(
            Interface::as_raw(&with_window),
            window,
            Interface::as_raw(data),
            &mut result,
        )
    };
    Some(r.ok().map(|()| {
        // SAFETY: 成功したので result は IAsyncOperation の参照を 1 つ持つ
        unsafe { IAsyncOperation::from_raw(result) }
    }))
}

type GetWindowIdFromWindowFn = unsafe extern "system" fn(HWND, *mut WindowId) -> HRESULT;

/// `GetWindowIdFromWindow`（`windows.ui.interop.h`）。
///
/// Windows SDK のインポートライブラリでは、API セット `ext-ms-win-windowing-external-l1-1-0` から
/// エクスポートされている。静的にリンクすると、この API セットが無い OS で起動できなくなるので、
/// 実行時に探す。見つからなければ `None`（呼び出し側は親ウィンドウを指定しない API に戻す）。
fn get_window_id_from_window() -> Option<GetWindowIdFromWindowFn> {
    static FN: OnceLock<Option<usize>> = OnceLock::new();
    let addr = (*FN.get_or_init(|| {
        // SAFETY: System32 の API セットだけを読む。読んだモジュールはプロセスが終わるまで解放しない
        unsafe {
            let module = LoadLibraryExW(
                w!("ext-ms-win-windowing-external-l1-1-0.dll"),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .ok()?;
            GetProcAddress(module, s!("GetWindowIdFromWindow")).map(|f| f as usize)
        }
    }))?;
    // SAFETY: GetProcAddress が返した GetWindowIdFromWindow の番地で、型は SDK のヘッダーどおり
    Some(unsafe { core::mem::transmute::<usize, GetWindowIdFromWindowFn>(addr) })
}

/// HWND に対応する `WindowId`。関数が無い・HWND が無効なら `None`。
pub fn window_id(hwnd: HWND) -> Option<WindowId> {
    let f = get_window_id_from_window()?;
    let mut id = WindowId::default();
    // SAFETY: id は呼び出しのあいだ生きている
    let hr = unsafe { f(hwnd, &mut id) };
    (hr.is_ok() && id.Value != 0).then_some(id)
}
