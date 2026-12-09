//! WebView2 の土台（#67 の PR 1。設計は `docs/design/67-webview2-approval.md`）。
//!
//! - ローダー（`WebView2Loader.dll`）は import しない。画面を出すときだけ、実行ファイルと同じフォルダから
//!   `LoadLibraryExW` で読み込み、`GetProcAddress` で関数を取る（設計書の 3-3）。サービスのプロセスは
//!   この処理を通らないので、ローダーを読み込まない
//! - WebView2 の環境とコントローラーは、専用のスレッド（STA）で作り、そのスレッドでメッセージを回す
//!   （設計書の 6-3。呼び出し元が MTA でも使える）
//! - 外の物を読まない設定（設計書の 5-3）：埋め込んだファイルだけを返す、CSP、ナビゲーションと新しい窓の
//!   禁止、ダウンロードと権限の拒否、DevTools・右クリック・ブラウザのショートカットなどを切る、InPrivate
//! - クラッシュの報告（設計書の 13）：`IsCustomCrashReportingEnabled` を `true` にして、Microsoft に
//!   クラッシュのデータを送らせない。ダンプそのものは、ユーザーデータのフォルダ
//!   （`ICoreWebView2Environment11::FailureReportFolderPath` が返すフォルダ）に書かれる（止める API は無い）
//!
//! PR 2 では、`selftest webview` が埋め込んだ承認の画面（[`crate::webview::APPROVAL_ASSETS`]）に見本の文面を
//! 送り、押されたボタンを出す（`--placeholder` で PR 1 の仮の画面）。確認のウィンドウ（[`super::confirm`]）は
//! まだ TaskDialog のまま（PR 3 で置き換える）。
//!
//! `webview2-com` は `windows` 0.62 の型を使うので、この境目では `windows_wv`（0.62）の型を使い、
//! 窓（0.101 で作る）の HWND は生のポインタで渡す。

use std::cell::Cell;
use std::ffi::c_void;
use std::rc::Rc;
use std::sync::OnceLock;
use std::sync::mpsc;

use webview2_com::Microsoft::Web::WebView2::Win32::{
    COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC, COREWEBVIEW2_PERMISSION_STATE_DENY,
    COREWEBVIEW2_PROCESS_FAILED_KIND, COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED,
    COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
    COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE, COREWEBVIEW2_WEB_ERROR_STATUS,
    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL, ICoreWebView2, ICoreWebView2_4, ICoreWebView2Controller,
    ICoreWebView2Deferral, ICoreWebView2Environment, ICoreWebView2Environment10,
    ICoreWebView2Environment11, ICoreWebView2EnvironmentOptions, ICoreWebView2Settings,
    ICoreWebView2Settings3, ICoreWebView2Settings4, ICoreWebView2Settings5, ICoreWebView2Settings6,
    ICoreWebView2Settings8,
};
use webview2_com::{
    CoreWebView2EnvironmentOptions, CreateCoreWebView2ControllerCompletedHandler,
    CreateCoreWebView2EnvironmentCompletedHandler, DownloadStartingEventHandler,
    NavigationCompletedEventHandler, NavigationStartingEventHandler,
    NewWindowRequestedEventHandler, PermissionRequestedEventHandler, ProcessFailedEventHandler,
    WebMessageReceivedEventHandler, WebResourceRequestedEventHandler, take_pwstr,
};
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::System::Com::{
    COINIT_APARTMENTTHREADED, CoInitializeEx, CoTaskMemFree, CoUninitialize,
};
use windows::Win32::System::LibraryLoader::{
    GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR,
    LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
    GetMessageW, IDC_ARROW, KillTimer, LoadCursorW, MSG, PostMessageW, PostQuitMessage,
    RegisterClassExW, SW_SHOW, SetTimer, ShowWindow, TranslateMessage, WM_CLOSE, WM_DESTROY,
    WM_SIZE, WM_TIMER, WNDCLASSEXW, WS_EX_APPWINDOW, WS_OVERLAPPEDWINDOW,
};
use windows::core::{HSTRING, PCWSTR, s, w};
use windows_wv::Win32::Foundation::{HWND as WvHwnd, RECT as WvRect};
use windows_wv::Win32::UI::Shell::SHCreateMemStream;
use windows_wv::core::{HRESULT as WvHresult, HSTRING as WvHstring, Interface, PWSTR as WvPwstr};

use crate::webview::{
    APPROVAL_ASSETS, Asset, CSP, ENTRY_URL, LOADER_DLL, ORIGIN, PLACEHOLDER_ASSETS, Route,
    allow_navigation, loader_path, route_request, user_data_folder,
};

/// `CreateCoreWebView2EnvironmentWithOptions`（`WebView2.h`）。
type CreateEnvironmentFn =
    unsafe extern "system" fn(*const u16, *const u16, *mut c_void, *mut c_void) -> i32;
/// `GetAvailableCoreWebView2BrowserVersionString`（`WebView2.h`）。
type GetVersionFn = unsafe extern "system" fn(*const u16, *mut *mut u16) -> i32;

/// 読み込んだローダーの関数。モジュールはプロセスが終わるまで解放しない（WebView2 が使い続けるため）。
struct Loader {
    create_environment: CreateEnvironmentFn,
    browser_version: GetVersionFn,
}

pub(super) fn wv_err(context: &str, e: &windows_wv::core::Error) -> String {
    format!("{context}（0x{:08X}）: {}", e.code().0 as u32, e.message())
}

/// `map_err` に渡す、文脈つきのエラーの文字列への変換。
pub(super) fn e(context: &'static str) -> impl Fn(windows_wv::core::Error) -> String {
    move |err| wv_err(context, &err)
}

fn hresult(context: &str, hr: i32) -> Result<(), String> {
    WvHresult(hr).ok().map_err(|e| wv_err(context, &e))
}

/// ローダーを読み込む（1 回だけ）。実行ファイルと同じフォルダに無い・読めないなら `Err`。
fn loader() -> Result<&'static Loader, String> {
    static LOADER: OnceLock<Result<Loader, String>> = OnceLock::new();
    LOADER.get_or_init(load).as_ref().map_err(Clone::clone)
}

fn load() -> Result<Loader, String> {
    let exe =
        std::env::current_exe().map_err(|e| format!("実行ファイルの場所を得られません: {e}"))?;
    let path = loader_path(&exe).ok_or_else(|| {
        format!(
            "実行ファイルの場所が絶対パスではありません（{}）",
            exe.display()
        )
    })?;
    let wide = HSTRING::from(path.as_os_str());
    // SAFETY: wide は絶対パスで、呼び出しのあいだ生きている。探すのは、そのファイルのフォルダ（依存の DLL）と
    // System32 だけ（カレントディレクトリや PATH は見ない）。読んだモジュールはプロセスが終わるまで解放しない
    let module = unsafe {
        LoadLibraryExW(
            PCWSTR(wide.as_ptr()),
            None,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    }
    .map_err(|e| super::sys::win_err(&format!("{LOADER_DLL} を読み込めません"), &e))?;
    // SAFETY: module は今読み込んだローダー。名前は WebView2.h の関数
    let (create, version) = unsafe {
        (
            GetProcAddress(module, s!("CreateCoreWebView2EnvironmentWithOptions")),
            GetProcAddress(module, s!("GetAvailableCoreWebView2BrowserVersionString")),
        )
    };
    let (Some(create), Some(version)) = (create, version) else {
        return Err(format!("{LOADER_DLL} に WebView2 の関数がありません"));
    };
    // SAFETY: GetProcAddress が返した番地で、型は WebView2.h の宣言どおり
    unsafe {
        Ok(Loader {
            create_environment: core::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                CreateEnvironmentFn,
            >(create),
            browser_version: core::mem::transmute::<
                unsafe extern "system" fn() -> isize,
                GetVersionFn,
            >(version),
        })
    }
}

/// WebView2 の実行環境（Evergreen）の版。ローダーが無い・実行環境が見つからなければ `Err`。
pub fn runtime_version() -> Result<String, String> {
    let loader = loader()?;
    let mut out: *mut u16 = core::ptr::null_mut();
    // SAFETY: 実行環境のフォルダは指定しない（null。インストールされた Evergreen を探す）。
    // out には CoTaskMemAlloc で取った文字列が返る
    let hr = unsafe { (loader.browser_version)(core::ptr::null(), &mut out) };
    hresult("GetAvailableCoreWebView2BrowserVersionString", hr)?;
    if out.is_null() {
        return Err("WebView2 の実行環境が見つかりません".into());
    }
    let version = take_pwstr(WvPwstr(out));
    Ok(version)
}

/// 仮の画面で、確かめた結果。
#[derive(Debug, Default)]
pub struct PreviewReport {
    /// 実行環境の版。
    pub runtime_version: String,
    /// 返した要求（200）の数。
    pub served: u32,
    /// 断った要求（403）の数。
    pub denied: u32,
    /// 取り消したナビゲーションの数（最初の 1 回のほか）。
    pub navigations_canceled: u32,
    /// 開かせなかった新しい窓の数。
    pub new_windows_blocked: u32,
    /// 取り消したダウンロードの数。
    pub downloads_canceled: u32,
    /// 断った権限の要求の数。
    pub permissions_denied: u32,
    /// 実行環境のプロセスの異常の知らせの数。
    pub process_failures: u32,
    /// 応答を設定できなかった要求の数（中身の無い 403 に替えたか、窓を閉じた）。
    pub response_failures: u32,
    /// 最初のページ（[`ENTRY_URL`]）を読み込めたか。ナビゲーションが終わる前に窓が閉じたら `None`。
    pub entry_loaded: Option<bool>,
    /// 画面から受け取ったメッセージの数（承認の画面のとき）。
    pub messages: u32,
    /// 見本のやりとり（文面・ガードの送信、タイマー、フォーカスの移動）の失敗の数（承認の画面のとき）。
    pub sample_failures: u32,
    /// クラッシュダンプが書かれるフォルダ（`ICoreWebView2Environment11::FailureReportFolderPath`）。
    /// 実行環境が古くて取れなければ `None`。
    pub failure_report_folder: Option<String>,
}

/// `selftest webview` で出す画面。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewUi {
    /// 埋め込んだ承認の画面に、見本の文面を送る（PR 2）。
    Approval,
    /// 外を読まない守りを確かめる仮の画面（PR 1）。
    Placeholder,
}

impl PreviewUi {
    fn assets(self) -> &'static [Asset] {
        match self {
            Self::Approval => APPROVAL_ASSETS,
            Self::Placeholder => PLACEHOLDER_ASSETS,
        }
    }
}

/// 画面を出し、利用者が窓を閉じるまで待つ（`selftest webview`）。
///
/// WebView2 の環境とコントローラーは、このために立てた STA のスレッドで作る。
pub fn preview(ui: PreviewUi) -> Result<PreviewReport, String> {
    let version = runtime_version()?;
    let worker = std::thread::Builder::new()
        .name("serk-webview".into())
        .spawn(move || run_preview(version, ui))
        .map_err(|e| format!("WebView2 のスレッドを起動できません: {e}"))?;
    worker
        .join()
        .map_err(|_| "WebView2 のスレッドが異常終了しました".to_string())?
}

/// 仮の画面の窓のクラス名。
const PREVIEW_CLASS: PCWSTR = w!("serk-webview-preview");

thread_local! {
    /// 窓の大きさに合わせるコントローラー（窓のスレッドだけが触る）。
    pub(super) static CONTROLLER: std::cell::RefCell<Option<ICoreWebView2Controller>> =
        const { std::cell::RefCell::new(None) };
    /// 応答を設定できなかった要求の保留（完了させずに持ち、コントローラーを閉じるまで既定の取得に進ませない）。
    pub(super) static DEFERRED: std::cell::RefCell<Vec<ICoreWebView2Deferral>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// 見本のやりとりの失敗の数（窓のスレッドだけが触る）。
    static SAMPLE_FAILURES: Cell<u32> = const { Cell::new(0) };
    /// 見本の文面を送る WebView（タイマーから `armed` を送る。窓のスレッドだけが触る）。
    static WEBVIEW: std::cell::RefCell<Option<ICoreWebView2>> =
        const { std::cell::RefCell::new(None) };
}

/// 画面の準備ができたら、WebView2 にキーボードのフォーカスを移す知らせ（コールバックの外で移す）。
const FOCUS_WEBVIEW: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 0x67;

/// 見本のガードの世代。
const SAMPLE_GEN: u64 = 1;
/// 見本のガードを明けるタイマーの ID と、明けるまでの時間（`attention::INPUT_GUARD` と同じ 700 ms）。
const ARM_TIMER: usize = 1;
const ARM_AFTER_MS: u32 = 700;

/// WebView に JSON を送る。
///
/// 送れなかったら、見本のやりとりの失敗として数える（[`SAMPLE_FAILURES`]）。
fn post_json(webview: &ICoreWebView2, value: &serde_json::Value) {
    // SAFETY: このスレッドで作った WebView。文字列は呼び出しのあいだ生きている
    let r = unsafe { webview.PostWebMessageAsJson(&WvHstring::from(value.to_string())) };
    if let Err(e) = r {
        sample_failed(&wv_err("PostWebMessageAsJson", &e));
    }
}

/// 見本のやりとり（文面・ガード・タイマー・フォーカス）の失敗を数え、出す。
fn sample_failed(what: &str) {
    SAMPLE_FAILURES.with(|c| c.set(c.get().saturating_add(1)));
    println!("  見本のやりとりに失敗しました: {what}");
}

/// このスレッドの STA。落とすときに `CoUninitialize` を呼ぶ。
///
/// 関数の最初に作り、最後に落ちるようにする（COM の参照をすべて落としてから解除する）。
pub(super) struct Apartment;

impl Apartment {
    pub(super) fn enter() -> Result<Self, String> {
        // SAFETY: このスレッドを STA にする（WebView2 は STA の UI スレッドで使う）。このスレッドは
        // この関数のために立てたもので、ほかの COM の使い手はいない
        unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
            .ok()
            .map_err(|e| super::sys::win_err("CoInitializeEx", &e))?;
        Ok(Self)
    }
}

impl Drop for Apartment {
    fn drop(&mut self) {
        // SAFETY: enter で成功した CoInitializeEx の対
        unsafe { CoUninitialize() };
    }
}

fn run_preview(runtime_version: String, ui: PreviewUi) -> Result<PreviewReport, String> {
    // 最初に作り、最後に落とす（下の COM の参照より長く生かす）
    let _apartment = Apartment::enter()?;
    let hwnd = create_window()?;
    let r = match attach_webview(hwnd, runtime_version, ui) {
        Ok(counters) => {
            pump();
            let mut report = counters.report();
            report.sample_failures = SAMPLE_FAILURES.with(Cell::get);
            Ok(report)
        }
        Err(e) => {
            // 途中で失敗しても、コントローラーを閉じてから窓を壊す
            close_controller();
            // SAFETY: hwnd はこのスレッドの窓
            let _ = unsafe { DestroyWindow(hwnd) };
            Err(e)
        }
    };
    // 窓を閉じる経路（WM_CLOSE）を通らずに抜けたときの備え。どの経路でも、COM の参照はここで落とす
    close_controller();
    DEFERRED.with(|d| d.borrow_mut().clear());
    WEBVIEW.with(|w| w.borrow_mut().take());
    r
}

/// コントローラーを閉じて、参照を落とす（窓を壊す前に呼ぶ）。
pub(super) fn close_controller() {
    let controller = CONTROLLER.with(|c| c.borrow_mut().take());
    if let Some(controller) = controller {
        // SAFETY: このスレッドで作ったコントローラーを閉じる
        let _ = unsafe { controller.Close() };
    }
}

/// 仮の画面の窓（0.101 で作る、親の無いトップレベルの窓）。
fn create_window() -> Result<HWND, String> {
    // SAFETY: 自分の実行ファイルのモジュール
    let instance = unsafe { GetModuleHandleW(None) }
        .map_err(|e| super::sys::win_err("GetModuleHandleW", &e))?;
    let class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance.into(),
        // SAFETY: システムの共有のカーソルを読むだけ
        hCursor: unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default(),
        lpszClassName: PREVIEW_CLASS,
        ..Default::default()
    };
    // SAFETY: class は呼び出しのあいだ生きている。同じ名前で 2 回登録すると失敗するが、作る窓には影響しない
    unsafe { RegisterClassExW(&class) };
    let title = HSTRING::from("serk の承認（WebView2 の確かめ）");
    // SAFETY: クラスは上で登録した。title は呼び出しのあいだ生きている
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW,
            PREVIEW_CLASS,
            PCWSTR(title.as_ptr()),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            720,
            560,
            None,
            None,
            Some(instance.into()),
            None,
        )
    }
    .map_err(|e| super::sys::win_err("CreateWindowExW", &e))?;
    // SAFETY: hwnd は今作った窓
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
    }
    Ok(hwnd)
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_SIZE => {
            fit_controller(hwnd);
            LRESULT(0)
        }
        FOCUS_WEBVIEW => {
            // 親の窓がフォーカスを持ったままだと、キー入力が WebView2 に届かない（設計書の 4-1）
            let controller = CONTROLLER.with(|c| c.borrow().clone());
            if let Some(controller) = controller {
                // SAFETY: このスレッドで作ったコントローラー
                let r =
                    unsafe { controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC) };
                if let Err(e) = r {
                    sample_failed(&wv_err("MoveFocus", &e));
                }
            }
            LRESULT(0)
        }
        WM_TIMER if wparam.0 == ARM_TIMER => {
            // SAFETY: hwnd はこの窓で、タイマーは 1 回だけ使う
            let _ = unsafe { KillTimer(Some(hwnd), ARM_TIMER) };
            WEBVIEW.with(|w| {
                if let Some(webview) = w.borrow().as_ref() {
                    post_json(
                        webview,
                        &serde_json::json!({"type": "armed", "gen": SAMPLE_GEN}),
                    );
                    println!("  armed（世代 {SAMPLE_GEN}）を送りました。ボタンを押せます");
                }
            });
            LRESULT(0)
        }
        WM_CLOSE => {
            // コントローラーを先に閉じ、それから窓を壊す
            close_controller();
            // SAFETY: hwnd はこの窓
            let _ = unsafe { DestroyWindow(hwnd) };
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: このスレッドのメッセージのループを終える
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: ほかのメッセージは既定の処理に渡す
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// コントローラーの大きさを、窓の中の大きさに合わせる。
pub(super) fn fit_controller(hwnd: HWND) {
    let mut rect = RECT::default();
    // SAFETY: hwnd はこのスレッドの窓。rect は呼び出しのあいだ生きている
    if unsafe { GetClientRect(hwnd, &mut rect) }.is_err() {
        return;
    }
    let bounds = WvRect {
        left: rect.left,
        top: rect.top,
        right: rect.right,
        bottom: rect.bottom,
    };
    CONTROLLER.with(|c| {
        if let Some(controller) = c.borrow().as_ref() {
            // SAFETY: このスレッドで作ったコントローラー
            let _ = unsafe { controller.SetBounds(bounds) };
        }
    });
}

/// このスレッドのメッセージを、窓が閉じる（`WM_QUIT`）まで回す。
fn pump() {
    let mut msg = MSG::default();
    // SAFETY: msg は呼び出しのあいだ生きている。このスレッドの窓のメッセージを回す
    unsafe {
        while GetMessageW(&mut msg, None, 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

/// 数えたもの（ハンドラーは窓のスレッドで呼ばれるので、`Rc<Cell<_>>` で分け合う）。
#[derive(Default)]
pub(super) struct Counters {
    runtime_version: String,
    failure_report_folder: Option<String>,
    served: Rc<Cell<u32>>,
    denied: Rc<Cell<u32>>,
    navigations_canceled: Rc<Cell<u32>>,
    new_windows_blocked: Rc<Cell<u32>>,
    downloads_canceled: Rc<Cell<u32>>,
    permissions_denied: Rc<Cell<u32>>,
    process_failures: Rc<Cell<u32>>,
    response_failures: Rc<Cell<u32>>,
    entry_loaded: Rc<Cell<Option<bool>>>,
    messages: Rc<Cell<u32>>,
}

impl Counters {
    fn report(&self) -> PreviewReport {
        PreviewReport {
            runtime_version: self.runtime_version.clone(),
            failure_report_folder: self.failure_report_folder.clone(),
            served: self.served.get(),
            denied: self.denied.get(),
            navigations_canceled: self.navigations_canceled.get(),
            new_windows_blocked: self.new_windows_blocked.get(),
            downloads_canceled: self.downloads_canceled.get(),
            permissions_denied: self.permissions_denied.get(),
            process_failures: self.process_failures.get(),
            response_failures: self.response_failures.get(),
            entry_loaded: self.entry_loaded.get(),
            messages: self.messages.get(),
            // 見本のやりとりの失敗は、窓のスレッドの数（run_preview で入れる）
            sample_failures: 0,
        }
    }
}

fn bump(c: &Rc<Cell<u32>>) {
    c.set(c.get().saturating_add(1));
}

/// 環境とコントローラーを作り、設定とハンドラーを付けて、仮の画面を開く。
fn attach_webview(hwnd: HWND, runtime_version: String, ui: PreviewUi) -> Result<Counters, String> {
    let environment = create_environment()?;
    let controller = create_controller(&environment, hwnd)?;
    // SAFETY: このスレッドで作ったコントローラー
    let webview = unsafe { controller.CoreWebView2() }
        .map_err(|e| wv_err("ICoreWebView2Controller::CoreWebView2", &e))?;
    apply_settings(&webview)?;
    let counters = Counters {
        runtime_version,
        failure_report_folder: failure_report_folder(&environment),
        ..Default::default()
    };
    let raw = hwnd.0 as isize;
    let hooks = Hooks {
        on_fatal: Rc::new(move |_| close_later(raw)),
        verbose: true,
    };
    add_handlers(&webview, &environment, &counters, &hooks, ui.assets())?;
    if ui == PreviewUi::Approval {
        add_sample_messages(&webview, &counters, hwnd)?;
        WEBVIEW.with(|w| *w.borrow_mut() = Some(webview.clone()));
    }
    CONTROLLER.with(|c| *c.borrow_mut() = Some(controller));
    fit_controller(hwnd);
    // SAFETY: ENTRY_URL は固定の文字列
    unsafe { webview.Navigate(&WvHstring::from(ENTRY_URL)) }
        .map_err(|e| wv_err("ICoreWebView2::Navigate", &e))?;
    Ok(counters)
}

/// クラッシュダンプが書かれるフォルダ。ICoreWebView2Environment11 が無ければ `None`。
pub(super) fn failure_report_folder(environment: &ICoreWebView2Environment) -> Option<String> {
    let environment11: ICoreWebView2Environment11 = environment.cast().ok()?;
    // SAFETY: このスレッドで作った環境。文字列は CoTaskMemAlloc で返る
    let path = uri_of(|p| unsafe { environment11.FailureReportFolderPath(p) });
    (!path.is_empty()).then_some(path)
}

pub(super) fn create_environment() -> Result<ICoreWebView2Environment, String> {
    let loader = loader()?;
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let folder = user_data_folder(&local)
        .ok_or("%LOCALAPPDATA% が絶対パスではありません（WebView2 のユーザーデータのフォルダを決められません）")?;
    std::fs::create_dir_all(&folder).map_err(|e| {
        format!(
            "WebView2 のユーザーデータのフォルダを作れません（{}）: {e}",
            folder.display()
        )
    })?;
    let folder = HSTRING::from(folder.as_os_str());

    let options = CoreWebView2EnvironmentOptions::default();
    // SAFETY: まだ COM に渡していないオプションを、このスレッドだけで書き換える
    unsafe {
        // Microsoft にクラッシュのデータを送らせない（ダンプはユーザーデータのフォルダに残る）
        options.set_is_custom_crash_reporting_enabled(true);
        // ブラウザの拡張機能を有効にしない（既定と同じだが、明示する）
        options.set_are_browser_extensions_enabled(false);
    }
    let options: ICoreWebView2EnvironmentOptions = options.into();

    let (tx, rx) = mpsc::channel();
    let handler =
        CreateCoreWebView2EnvironmentCompletedHandler::create(Box::new(move |hr, environment| {
            let _ = tx.send(hr.map(|()| environment));
            Ok(())
        }));
    // SAFETY: 実行環境のフォルダは指定しない（Evergreen）。folder・options・handler は呼び出しのあいだ
    // 生きていて、options と handler はローダーが参照を足して持つ
    let hr = unsafe {
        (loader.create_environment)(
            core::ptr::null(),
            folder.as_ptr(),
            options.as_raw(),
            handler.as_raw(),
        )
    };
    hresult("CreateCoreWebView2EnvironmentWithOptions", hr)?;
    webview2_com::wait_with_pump(rx)
        .map_err(|e| format!("WebView2 の環境を待てません: {e}"))?
        .map_err(|e| wv_err("WebView2 の環境の作成", &e))?
        .ok_or_else(|| "WebView2 の環境が返りませんでした".to_string())
}

pub(super) fn create_controller(
    environment: &ICoreWebView2Environment,
    hwnd: HWND,
) -> Result<ICoreWebView2Controller, String> {
    // InPrivate で作る（キャッシュ・Cookie・ストレージをディスクに書かない）。古い実行環境で
    // ICoreWebView2Environment10 が無ければ、InPrivate にできないので作らない
    let environment10: ICoreWebView2Environment10 = environment
        .cast()
        .map_err(|e| wv_err("ICoreWebView2Environment10（InPrivate）", &e))?;
    // SAFETY: このスレッドで作った環境
    let options = unsafe { environment10.CreateCoreWebView2ControllerOptions() }
        .map_err(|e| wv_err("CreateCoreWebView2ControllerOptions", &e))?;
    // SAFETY: 今作ったオプション
    unsafe { options.SetIsInPrivateModeEnabled(true) }
        .map_err(|e| wv_err("SetIsInPrivateModeEnabled", &e))?;

    let (tx, rx) = mpsc::channel();
    let handler =
        CreateCoreWebView2ControllerCompletedHandler::create(Box::new(move |hr, controller| {
            let _ = tx.send(hr.map(|()| controller));
            Ok(())
        }));
    let parent = WvHwnd(hwnd.0);
    // SAFETY: parent はこのスレッドの窓（窓が閉じるまでコントローラーを閉じない）
    unsafe { environment10.CreateCoreWebView2ControllerWithOptions(parent, &options, &handler) }
        .map_err(|e| wv_err("CreateCoreWebView2ControllerWithOptions", &e))?;
    webview2_com::wait_with_pump(rx)
        .map_err(|e| format!("WebView2 のコントローラーを待てません: {e}"))?
        .map_err(|e| wv_err("WebView2 のコントローラーの作成", &e))?
        .ok_or_else(|| "WebView2 のコントローラーが返りませんでした".to_string())
}

/// 設定（設計書の 5-3）。どれか 1 つでも入れられなければ `Err`（古い実行環境では画面を出さない）。
pub(super) fn apply_settings(webview: &ICoreWebView2) -> Result<(), String> {
    // SAFETY: このスレッドで作った WebView の設定を書き換える
    unsafe {
        let settings: ICoreWebView2Settings =
            webview.Settings().map_err(e("ICoreWebView2::Settings"))?;
        settings
            .SetAreDevToolsEnabled(false)
            .map_err(e("SetAreDevToolsEnabled"))?;
        settings
            .SetAreDefaultContextMenusEnabled(false)
            .map_err(e("SetAreDefaultContextMenusEnabled"))?;
        settings
            .SetAreDefaultScriptDialogsEnabled(false)
            .map_err(e("SetAreDefaultScriptDialogsEnabled"))?;
        settings
            .SetIsStatusBarEnabled(false)
            .map_err(e("SetIsStatusBarEnabled"))?;
        settings
            .SetIsZoomControlEnabled(false)
            .map_err(e("SetIsZoomControlEnabled"))?;
        settings
            .SetAreHostObjectsAllowed(false)
            .map_err(e("SetAreHostObjectsAllowed"))?;
        // 画面と Rust のやりとり（PR 3）で使う
        settings
            .SetIsWebMessageEnabled(true)
            .map_err(e("SetIsWebMessageEnabled"))?;

        let s3: ICoreWebView2Settings3 = settings.cast().map_err(e("ICoreWebView2Settings3"))?;
        // F5・Ctrl+P・F12・Ctrl+F などのブラウザのショートカット
        s3.SetAreBrowserAcceleratorKeysEnabled(false)
            .map_err(e("SetAreBrowserAcceleratorKeysEnabled"))?;
        let s4: ICoreWebView2Settings4 = settings.cast().map_err(e("ICoreWebView2Settings4"))?;
        s4.SetIsPasswordAutosaveEnabled(false)
            .map_err(e("SetIsPasswordAutosaveEnabled"))?;
        s4.SetIsGeneralAutofillEnabled(false)
            .map_err(e("SetIsGeneralAutofillEnabled"))?;
        let s5: ICoreWebView2Settings5 = settings.cast().map_err(e("ICoreWebView2Settings5"))?;
        s5.SetIsPinchZoomEnabled(false)
            .map_err(e("SetIsPinchZoomEnabled"))?;
        let s6: ICoreWebView2Settings6 = settings.cast().map_err(e("ICoreWebView2Settings6"))?;
        s6.SetIsSwipeNavigationEnabled(false)
            .map_err(e("SetIsSwipeNavigationEnabled"))?;
        let s8: ICoreWebView2Settings8 = settings.cast().map_err(e("ICoreWebView2Settings8"))?;
        // 外を読まないので、SmartScreen の確かめは要らない
        s8.SetIsReputationCheckingRequired(false)
            .map_err(e("SetIsReputationCheckingRequired"))?;
    }
    Ok(())
}

/// 要求に返す応答を作る。
fn response(
    environment: &ICoreWebView2Environment,
    asset: Option<&Asset>,
) -> windows_wv::core::Result<
    webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2WebResourceResponse,
> {
    let (status, reason, mime, body): (i32, &str, &str, &[u8]) = match asset {
        Some(a) => (200, "OK", a.mime, a.body),
        None => (403, "Forbidden", "text/plain; charset=utf-8", b""),
    };
    // SAFETY: body の写しを持つストリームを作る（body は呼び出しのあいだ生きている）
    let stream = unsafe { SHCreateMemStream(Some(body)) }.ok_or_else(|| {
        windows_wv::core::Error::from(windows_wv::Win32::Foundation::E_OUTOFMEMORY)
    })?;
    let headers = format!(
        "Content-Type: {mime}\r\nContent-Security-Policy: {CSP}\r\nX-Content-Type-Options: nosniff\r\nCache-Control: no-store"
    );
    // SAFETY: このスレッドで作った環境。文字列は呼び出しのあいだ生きている
    unsafe {
        environment.CreateWebResourceResponse(
            &stream,
            status,
            &WvHstring::from(reason),
            &WvHstring::from(headers),
        )
    }
}

/// `get_Uri` などの、CoTaskMemAlloc で返る文字列を受け取る。
pub(super) fn uri_of(f: impl FnOnce(*mut WvPwstr) -> windows_wv::core::Result<()>) -> String {
    let mut p = WvPwstr::null();
    match f(&mut p) {
        Ok(()) => take_pwstr(p),
        Err(_) => {
            if !p.is_null() {
                // SAFETY: 失敗しても返った文字列は解放する
                unsafe { CoTaskMemFree(Some(p.0 as *const c_void)) };
            }
            String::new()
        }
    }
}

/// 要求に応答を設定する。埋め込んだファイルを返したら `None`、断ったら（403）その URI を返す。
fn answer_request(
    assets: &'static [Asset],
    environment: &ICoreWebView2Environment,
    args: &webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2WebResourceRequestedEventArgs,
) -> windows_wv::core::Result<Option<String>> {
    // SAFETY: 窓のスレッドで呼ばれるイベントの引数
    let request = unsafe { args.Request()? };
    // SAFETY: 同上
    let uri = uri_of(|p| unsafe { request.Uri(p) });
    let (asset, denied) = match route_request(&uri, assets) {
        Route::Serve(a) => (Some(a), None),
        Route::Deny => (None, Some(uri)),
    };
    let resp = response(environment, asset)?;
    // SAFETY: 同上
    unsafe { args.SetResponse(&resp)? };
    Ok(denied)
}

/// 承認の画面とのやりとりの見本（PR 2 の確かめ用。PR 3 で本物の状態に置き換える）。
///
/// 画面の `ready` を受けたら、見本の文面（`show`）とガード（`guard`）を送り、700 ms 後に `armed` を送る。
/// 画面の `choose` は、押されたボタンと世代を出すだけで、承認も Windows Hello もしない。
fn add_sample_messages(
    webview: &ICoreWebView2,
    counters: &Counters,
    hwnd: HWND,
) -> Result<(), String> {
    let received = Rc::clone(&counters.messages);
    let raw = hwnd.0 as isize;
    let handler = WebMessageReceivedEventHandler::create(Box::new(move |sender, args| {
        let (Some(webview), Some(args)) = (sender, args) else {
            return Ok(());
        };
        // SAFETY: 窓のスレッドで呼ばれるイベントの引数
        let source = uri_of(|p| unsafe { args.Source(p) });
        if !source.starts_with(&format!("{ORIGIN}/")) {
            println!("  知らないオリジンからのメッセージを捨てました: {source}");
            return Ok(());
        }
        // SAFETY: 同上
        let json = uri_of(|p| unsafe { args.WebMessageAsJson(p) });
        let Ok(message) = serde_json::from_str::<serde_json::Value>(&json) else {
            println!("  JSON でないメッセージを捨てました");
            return Ok(());
        };
        bump(&received);
        match message["type"].as_str() {
            Some("ready") => {
                post_json(
                    &webview,
                    &serde_json::json!({
                        "type": "show",
                        "heading": "Vault「selftest-prod」の読み取りを承認しますか（見本）",
                        "lines": [
                            "操作: 読み取り",
                            "アイテム: selftest-item",
                            "呼び出し元: serk get（見本）",
                            "",
                            "［15 分間承認］を選ぶと: この Vault の読み取りを 15 分間、承認なしで通します",
                        ],
                        "approve": "今回のみ承認",
                        "timed": "15 分間承認",
                    }),
                );
                post_json(
                    &webview,
                    &serde_json::json!({"type": "guard", "gen": SAMPLE_GEN}),
                );
                // SAFETY: hwnd はこのスレッドの窓
                let timer = unsafe {
                    SetTimer(
                        Some(HWND(raw as *mut c_void)),
                        ARM_TIMER,
                        ARM_AFTER_MS,
                        None,
                    )
                };
                // 0 なら、ガードを明けられない（画面を操作できない）
                if timer == 0 {
                    sample_failed("SetTimer（armed を送るタイマー）");
                }
                // フォーカスはコールバックの外（窓のメッセージ）で移す
                // SAFETY: 窓が既に無ければ PostMessageW が失敗するだけ
                let focus = unsafe {
                    PostMessageW(
                        Some(HWND(raw as *mut c_void)),
                        FOCUS_WEBVIEW,
                        WPARAM(0),
                        LPARAM(0),
                    )
                };
                if focus.is_err() {
                    sample_failed("PostMessageW（フォーカスを移す知らせ）");
                }
                println!("  show と guard（世代 {SAMPLE_GEN}）を送りました");
            }
            Some("choose") => println!(
                "  押されたボタン: {}（世代 {}）",
                message["button"].as_str().unwrap_or("?"),
                message["gen"]
            ),
            _ => println!("  知らないメッセージ: {json}"),
        }
        Ok(())
    }));
    let mut token = 0i64;
    // SAFETY: このスレッドで作った WebView
    unsafe { webview.add_WebMessageReceived(&handler, &mut token) }
        .map_err(e("add_WebMessageReceived"))
}

/// 窓に閉じる知らせを送る（コールバックの中では窓を壊さない。設計書の 10）。
fn close_later(raw: isize) {
    // SAFETY: 窓が既に無ければ PostMessageW が失敗するだけ
    let _ = unsafe {
        PostMessageW(
            Some(HWND(raw as *mut c_void)),
            WM_CLOSE,
            WPARAM(0),
            LPARAM(0),
        )
    };
}

/// ハンドラーから呼び出し側へ知らせること。
pub(super) struct Hooks {
    /// 画面を続けられないこと（応答を設定できない要求、最初のページを読めない、ブラウザや描画のプロセスが
    /// 落ちた）が起きた。WebView2 のコールバックの中で呼ばれるので、窓やコントローラーを壊さずに、
    /// 窓に知らせを送るだけにする（設計書の 10）。
    pub on_fatal: Rc<dyn Fn(&str)>,
    /// 断った要求などを標準出力に出すか（`selftest webview` だけ）。承認ヘルパーは標準出力をブリッジとの
    /// やりとりに使うので、確認の窓では出さない。
    pub verbose: bool,
}

/// ハンドラーを付ける（設計書の 5-3）。
pub(super) fn add_handlers(
    webview: &ICoreWebView2,
    environment: &ICoreWebView2Environment,
    counters: &Counters,
    hooks: &Hooks,
    assets: &'static [Asset],
) -> Result<(), String> {
    let verbose = hooks.verbose;
    let mut token = 0i64;

    // すべての要求を受け、埋め込んだファイルだけを返す。ほかは 403（ネットワークに出さない）
    {
        let environment = environment.clone();
        let served = Rc::clone(&counters.served);
        let denied = Rc::clone(&counters.denied);
        let failures = Rc::clone(&counters.response_failures);
        let on_fatal = Rc::clone(&hooks.on_fatal);
        let handler = WebResourceRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            match answer_request(assets, &environment, &args) {
                // 数えるのは、応答を設定できたあとだけ
                Ok(Some(uri)) => {
                    bump(&denied);
                    if verbose {
                        println!("  断った要求: {uri}");
                    }
                }
                Ok(None) => bump(&served),
                Err(_) => {
                    // 応答を設定できないと、WebView2 が既定の取得（ネットワーク）に進むおそれがある。
                    // 中身の無い 403 をもう一度だけ試す
                    let fallback = response(&environment, None)
                        // SAFETY: 窓のスレッドで呼ばれるイベントの引数
                        .and_then(|r| unsafe { args.SetResponse(&r) });
                    bump(&failures);
                    if fallback.is_err() {
                        // それも設定できなければ、要求を保留したまま（完了させずに）持ち、呼び出し側に
                        // 知らせる（窓を閉じる・TaskDialog に戻す）。コントローラーを閉じるまで、この要求は
                        // 取得に進まない。コールバックの中ではコントローラーも窓も壊さない（設計書の 10）
                        on_fatal("要求に応答を設定できません");
                        // SAFETY: 同上
                        match unsafe { args.GetDeferral() } {
                            Ok(deferral) => DEFERRED.with(|d| d.borrow_mut().push(deferral)),
                            // 保留もできなければ、エラーを返す（閉じる知らせは送ってある）
                            Err(err) => return Err(err),
                        }
                    }
                }
            }
            Ok(())
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe {
            webview
                .AddWebResourceRequestedFilter(
                    &WvHstring::from("*"),
                    COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL,
                )
                .map_err(e("AddWebResourceRequestedFilter"))?;
            webview
                .add_WebResourceRequested(&handler, &mut token)
                .map_err(e("add_WebResourceRequested"))?;
        }
    }

    // ナビゲーションは最初の 1 回（ENTRY_URL）だけ。フレームのナビゲーションはすべて取り消す
    {
        let first = Rc::new(Cell::new(true));
        let canceled = Rc::clone(&counters.navigations_canceled);
        let handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            let uri = uri_of(|p| unsafe { args.Uri(p) });
            if allow_navigation(&uri, first.get()) {
                first.set(false);
                return Ok(());
            }
            bump(&canceled);
            if verbose {
                println!("  取り消したナビゲーション: {uri}");
            }
            // SAFETY: 同上
            unsafe { args.SetCancel(true) }
        }));
        let frame_canceled = Rc::clone(&counters.navigations_canceled);
        let frame_handler = NavigationStartingEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            bump(&frame_canceled);
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.SetCancel(true) }
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe {
            webview
                .add_NavigationStarting(&handler, &mut token)
                .map_err(e("add_NavigationStarting"))?;
            webview
                .add_FrameNavigationStarting(&frame_handler, &mut token)
                .map_err(e("add_FrameNavigationStarting"))?;
        }
    }

    // 最初のページ（ENTRY_URL）を読み込めたか
    {
        let loaded = Rc::clone(&counters.entry_loaded);
        let on_fatal = Rc::clone(&hooks.on_fatal);
        let handler = NavigationCompletedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            let mut ok = windows_wv::core::BOOL::default();
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.IsSuccess(&mut ok)? };
            // 最初の 1 回だけを記録する（ほかのナビゲーションは取り消すので、届いても失敗になる）
            if loaded.get().is_none() {
                loaded.set(Some(ok.as_bool()));
                if !ok.as_bool() {
                    let mut status = COREWEBVIEW2_WEB_ERROR_STATUS::default();
                    // SAFETY: 同上
                    let _ = unsafe { args.WebErrorStatus(&mut status) };
                    if verbose {
                        println!(
                            "  最初のページを読み込めません: WebErrorStatus {}",
                            status.0
                        );
                    }
                    on_fatal("最初のページを読み込めません");
                }
            }
            Ok(())
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe { webview.add_NavigationCompleted(&handler, &mut token) }
            .map_err(e("add_NavigationCompleted"))?;
    }

    // 新しい窓を開かせない（Handled にして、NewWindow を渡さない）
    {
        let blocked = Rc::clone(&counters.new_windows_blocked);
        let handler = NewWindowRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            bump(&blocked);
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.SetHandled(true) }
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe { webview.add_NewWindowRequested(&handler, &mut token) }
            .map_err(e("add_NewWindowRequested"))?;
    }

    // ダウンロードは取り消す
    {
        let webview4: ICoreWebView2_4 = webview.cast().map_err(e("ICoreWebView2_4"))?;
        let canceled = Rc::clone(&counters.downloads_canceled);
        let handler = DownloadStartingEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            bump(&canceled);
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.SetCancel(true) }
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe { webview4.add_DownloadStarting(&handler, &mut token) }
            .map_err(e("add_DownloadStarting"))?;
    }

    // 権限（カメラ・通知・クリップボードなど）はすべて断る
    {
        let denied = Rc::clone(&counters.permissions_denied);
        let handler = PermissionRequestedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            bump(&denied);
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.SetState(COREWEBVIEW2_PERMISSION_STATE_DENY) }
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe { webview.add_PermissionRequested(&handler, &mut token) }
            .map_err(e("add_PermissionRequested"))?;
    }

    // 実行環境のプロセスの異常。ブラウザのプロセスが終わったら、窓を閉じる（PR 3 では TaskDialog に戻す）
    {
        let failures = Rc::clone(&counters.process_failures);
        let on_fatal = Rc::clone(&hooks.on_fatal);
        let handler = ProcessFailedEventHandler::create(Box::new(move |_, args| {
            let Some(args) = args else { return Ok(()) };
            bump(&failures);
            let mut kind = COREWEBVIEW2_PROCESS_FAILED_KIND::default();
            // SAFETY: 窓のスレッドで呼ばれるイベントの引数
            unsafe { args.ProcessFailedKind(&mut kind)? };
            if verbose {
                println!("  実行環境のプロセスの異常: 種類 {}", kind.0);
            }
            // ブラウザのプロセスか、メインフレームの描画のプロセスが落ちた・応答しない。コールバックの中では
            // 窓を壊さず、呼び出し側に知らせるだけにする（設計書の 10）
            if [
                COREWEBVIEW2_PROCESS_FAILED_KIND_BROWSER_PROCESS_EXITED,
                COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_EXITED,
                COREWEBVIEW2_PROCESS_FAILED_KIND_RENDER_PROCESS_UNRESPONSIVE,
            ]
            .contains(&kind)
            {
                on_fatal("WebView2 のプロセスが落ちました");
            }
            Ok(())
        }));
        // SAFETY: このスレッドで作った WebView
        unsafe { webview.add_ProcessFailed(&handler, &mut token) }
            .map_err(e("add_ProcessFailed"))?;
    }
    Ok(())
}
