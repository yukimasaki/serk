//! 確認の窓の WebView2 版（#67 の PR 3。設計は `docs/design/67-webview2-approval.md` の 4・6・7・10）。
//!
//! 窓（Win32 のトップレベルの窓）は serk が作り、前に出す仕組み（[`super::attention`]）・時間切れ・
//! Windows Hello の親はこの窓で持つ。WebView2 は窓の中身（埋め込んだ承認の画面）を描くだけで、画面から
//! 受け取るのは `ready` と押したボタンの種類（世代つき）だけ。承認・拒否・時間切れは、この窓のスレッドの
//! 状態（[`Phase`]）だけで決める。
//!
//! - 窓は専用のスレッド（STA）で作り、作成から破棄までをそこで行う（呼び出し元が MTA でも使える。6-3）
//! - 窓を先に出して前に出し（4-1）、WebView2 は窓の中で読み込む。5 秒で `ready` が来なければ戻す
//! - 入力のガード（K5）は Rust の側で持つ。始めるたびに世代を 1 増やして画面に `guard` を送り、
//!   [`INPUT_GUARD`] のあと `armed` を送る。`choose` は、今の世代でガードの外のときだけ受ける（7-1）
//! - 時間切れ（K3）は窓を出した時刻から数え、本人確認に進む直前にも確かめる
//! - WebView2 のコールバックの中では、窓もコントローラーも壊さない。決めたことを状態に書き、窓に知らせを
//!   送るだけにする（10）。TaskDialog に戻すことを予約したら [`Phase::FallingBack`] に移し、以降の
//!   `choose` を受けない
//! - 本人確認を始める前に WebView2 が使えなくなったら、本人確認の関数を呼び出し側に返し、TaskDialog に
//!   戻させる（[`WebOutcome::Fallback`]）。本人確認を始めたあとは戻さない
//! - 画面に送る文面（Vault などの名前を含む）は、`Zeroizing` のバッファに、先に容量を取ってから書き、
//!   渡し終えたら消す（6-1）
//! - 窓を閉じたあとに、WebView2 のクラッシュダンプのフォルダの中身を消す（13）
//! - タイトルバーの配色とアイコンは、承認の画面の見た目に合わせる（#289。[`approval_chrome`]）。
//!   DWM の属性が使えない OS では既定のまま（失敗しても窓の作成は止めない）

use std::any::Any;
use std::cell::RefCell;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde::Serialize;
use webview2_com::Microsoft::Web::WebView2::Win32::ICoreWebView2;
use webview2_com::WebMessageReceivedEventHandler;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Dwm::{
    DWMWA_BORDER_COLOR, DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
    DwmSetWindowAttribute,
};
use windows::Win32::Graphics::Gdi::{
    BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
    DeleteObject, GetMonitorInfoW, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::UI::HiDpi::GetDpiForWindow;
use windows::Win32::UI::Input::KeyboardAndMouse::VK_ESCAPE;
use windows::Win32::UI::WindowsAndMessaging::{
    CW_USEDEFAULT, CreateIconIndirect, CreateWindowExW, DefWindowProcW, DestroyWindow,
    DispatchMessageW, GetMessageW, GetWindowRect, HICON, HWND_NOTOPMOST, ICONINFO, IDC_ARROW,
    KillTimer, LoadCursorW, MSG, PostMessageW, PostQuitMessage, RegisterClassExW, SW_SHOW,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SetTimer, SetWindowPos, ShowWindow,
    TranslateMessage, WA_ACTIVE, WA_CLICKACTIVE, WM_ACTIVATE, WM_APP, WM_CLOSE, WM_DESTROY,
    WM_DPICHANGED, WM_KEYDOWN, WM_SETFOCUS, WM_SETTINGCHANGE, WM_SIZE, WM_TIMER, WNDCLASSEXW,
    WS_CAPTION, WS_EX_APPWINDOW, WS_OVERLAPPED, WS_SYSMENU,
};
use windows::core::{BOOL, HSTRING, PCWSTR, w};
use windows_wv::core::PCWSTR as WvPcwstr;
use zeroize::Zeroizing;

use super::attention::{Attention, INPUT_GUARD};
use super::webview::{
    Apartment, CONTROLLER, Counters, DEFERRED, Hooks, add_handlers, apply_settings,
    close_controller, create_controller, create_environment, e, failure_report_folder,
    fit_controller, runtime_version, uri_of, wv_err,
};
use crate::approval_chrome;
use crate::engine::ConfirmText;
use crate::webview::{APPROVAL_ASSETS, ENTRY_URL, ORIGIN, user_data_folder};

/// 本人確認の関数（型を消したもの）。確認の窓と、本人確認を始めたかを受け取る。
pub(super) type Verify = Box<dyn FnOnce(HWND, bool) -> Box<dyn Any + Send> + Send>;

/// 確認の窓の結果。
pub(super) enum WebOutcome {
    /// 承認のボタンが押され、本人確認の関数が戻った。
    Approved(Box<dyn Any + Send>),
    /// 拒否・閉じた（`"canceled"`）・時間切れ（`"timeout"`）・本人確認のスレッドを起動できなかった
    /// （`"worker_failed"`）。
    Denied(&'static str),
    /// 本人確認を始める前に WebView2 を使えなくなった。本人確認の関数を返すので、TaskDialog に戻す。
    Fallback { verify: Verify, reason: String },
    /// 本人確認のスレッドが異常終了した。
    Failed(String),
}

/// `ready` を待つ長さ（4-1）。過ぎたら TaskDialog に戻す。
const READY_TIMEOUT: Duration = Duration::from_secs(5);
/// 状態を見回すタイマー（時間切れ・ガード・`ready` の待ち）。
const TICK_TIMER: usize = 1;
const TICK_MS: u32 = 100;

/// 窓への知らせ（WebView2 のコールバックの外で処理する）。
const WM_END: u32 = WM_APP + 0x61;
const WM_VERIFIED: u32 = WM_APP + 0x62;
const WM_FOCUS: u32 = WM_APP + 0x63;

/// 窓の大きさ（96 dpi のとき。枠とタイトルバーを含む）。高さは、高機密の Vault の時間付きの承認（本文の
/// 6 行と、時間付きを選んだときの範囲の行）が、スクロールせずに収まる見込みの大きさ（#67 の見た目の
/// 仕上げ。Linux の Chromium で 544×441 の表示域で確かめた。収まらないときは本文だけがスクロールする）。
const WIDTH: i32 = 560;
const HEIGHT: i32 = 480;

/// 窓のクラス名とタイトル（TaskDialog の確認のウィンドウと同じタイトル）。
const CLASS: PCWSTR = w!("serk-confirm-webview");
const TITLE: &str = "serk の承認";

/// 確認の窓の状態（6-3）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// 窓を出し、画面の `ready` を待っている。
    Loading,
    /// 文面を出した。ボタンを受ける。
    Shown,
    /// 本人確認のあいだ。`choose` も窓を閉じる操作も受けない。
    Verifying,
    /// TaskDialog に戻すことを予約した。以降は何も受けない。
    FallingBack,
    /// 結果を決め、窓を閉じる。
    Closing,
}

/// 窓を閉じる理由。
enum End {
    Denied(&'static str),
    Fallback(String),
    Verified,
}

/// 窓のスレッドの状態（窓 1 つにつき 1 つ。窓のスレッドだけが触る）。
struct State {
    phase: Phase,
    text: ConfirmText,
    created: Instant,
    deadline: Instant,
    /// ガードの世代（始めるたびに 1 増やす）と、始めた時刻、明けたか。
    generation: u64,
    guard_since: Instant,
    armed: bool,
    verify: Option<Verify>,
    worker: Option<JoinHandle<Box<dyn Any + Send>>>,
    verify_done: Arc<AtomicBool>,
    end: Option<End>,
    webview: Option<ICoreWebView2>,
}

thread_local! {
    static STATE: RefCell<Option<State>> = const { RefCell::new(None) };
}

/// 状態を借りて `f` を呼ぶ（状態が無ければ `None`）。`f` の中で WebView2 や窓の API を呼ばない。
fn with_state<R>(f: impl FnOnce(&mut State) -> R) -> Option<R> {
    STATE.with(|s| s.borrow_mut().as_mut().map(f))
}

/// 確認の窓を出し、承認のボタンが押されたら `verify` で本人確認する。`deadline` を過ぎたら時間切れ。
///
/// 専用のスレッド（STA）で窓を回し、終わるまで戻らない。
pub(super) fn confirm(text: &ConfirmText, verify: Verify, deadline: Instant) -> WebOutcome {
    // 実行環境が無ければ、窓を出す前に戻す
    if let Err(reason) = runtime_version() {
        return WebOutcome::Fallback { verify, reason };
    }
    let text = text.clone();
    // 本人確認の関数は、スレッドを起動できなかったときに取り戻せるよう、共有の入れ物で渡す
    let slot = Arc::new(std::sync::Mutex::new(Some(verify)));
    let in_thread = Arc::clone(&slot);
    let spawned = std::thread::Builder::new()
        .name("serk-confirm-webview".into())
        .spawn(move || {
            let verify = in_thread.lock().ok().and_then(|mut v| v.take());
            match verify {
                Some(verify) => run(text, verify, deadline),
                None => WebOutcome::Failed("本人確認の関数がありません".into()),
            }
        });
    match spawned {
        Ok(worker) => worker
            .join()
            .unwrap_or_else(|_| WebOutcome::Failed("確認の窓のスレッドが異常終了しました".into())),
        Err(e) => match slot.lock().ok().and_then(|mut v| v.take()) {
            Some(verify) => WebOutcome::Fallback {
                verify,
                reason: format!("確認の窓のスレッドを起動できません: {e}"),
            },
            None => WebOutcome::Failed("本人確認の関数がありません".into()),
        },
    }
}

/// 窓のスレッドの本体。
fn run(text: ConfirmText, verify: Verify, deadline: Instant) -> WebOutcome {
    let _apartment = match Apartment::enter() {
        Ok(a) => a,
        Err(reason) => return WebOutcome::Fallback { verify, reason },
    };
    let hwnd = match create_window() {
        Ok(h) => h,
        Err(reason) => return WebOutcome::Fallback { verify, reason },
    };
    let now = Instant::now();
    STATE.with(|s| {
        *s.borrow_mut() = Some(State {
            phase: Phase::Loading,
            text,
            created: now,
            deadline,
            generation: 1,
            guard_since: now,
            armed: false,
            verify: Some(verify),
            worker: None,
            verify_done: Arc::new(AtomicBool::new(false)),
            end: None,
            webview: None,
        })
    });
    // 前に出す・点滅させる・通知する（K1）。窓が壊れるまで生かしておく
    let attention = Attention::default();
    // SAFETY: hwnd は今作った窓
    unsafe {
        let _ = ShowWindow(hwnd, SW_SHOW);
    }
    attention.attach(hwnd);
    // SAFETY: hwnd はこのスレッドの窓
    let timer = unsafe { SetTimer(Some(hwnd), TICK_TIMER, TICK_MS, None) };

    let mut dump_folder = None;
    let attached = if timer == 0 {
        Err("SetTimer に失敗しました".to_string())
    } else {
        attach(hwnd, &mut dump_folder)
    };
    match attached {
        Ok(()) => pump(),
        Err(reason) => {
            // 環境やコントローラーを待つあいだに、利用者が閉じた・時間切れになった（窓が壊れて待ちが
            // 終わった）ときは、決まった結果をそのまま返す。決まっていなければ TaskDialog に戻す
            with_state(|st| {
                if st.end.is_none() {
                    st.phase = Phase::FallingBack;
                    st.end = Some(End::Fallback(reason));
                }
            });
            close_controller();
            // SAFETY: hwnd はこのスレッドの窓
            let _ = unsafe { DestroyWindow(hwnd) };
        }
    }
    // 窓を閉じる経路を通らずに抜けたときの備え。COM の参照はここで落とす
    close_controller();
    DEFERRED.with(|d| d.borrow_mut().clear());
    let state = STATE.with(|s| s.borrow_mut().take());
    if let Some(folder) = dump_folder {
        clear_dumps(&folder);
    }
    let Some(mut state) = state else {
        return WebOutcome::Failed("確認の窓の状態がありません".into());
    };
    state.webview = None;
    match state.end.take() {
        Some(End::Verified) => join(state.worker.take()),
        Some(End::Denied(reason)) => WebOutcome::Denied(reason),
        Some(End::Fallback(reason)) => match state.verify.take() {
            Some(verify) => WebOutcome::Fallback { verify, reason },
            None => join(state.worker.take()),
        },
        // 理由を決めずに窓が壊れた：本人確認を始めていれば終わるのを待ち、始めていなければ戻す
        None => match state.verify.take() {
            Some(verify) => WebOutcome::Fallback {
                verify,
                reason: "確認の窓が閉じました".into(),
            },
            None => join(state.worker.take()),
        },
    }
}

/// 本人確認のスレッドが終わるのを待ち、結果を返す。
fn join(worker: Option<JoinHandle<Box<dyn Any + Send>>>) -> WebOutcome {
    match worker.map(JoinHandle::join) {
        Some(Ok(result)) => WebOutcome::Approved(result),
        Some(Err(_)) => WebOutcome::Failed("本人確認のスレッドが異常終了しました".into()),
        None => WebOutcome::Failed("本人確認のスレッドがありません".into()),
    }
}

/// 確認の窓（0.101 で作る、親の無いトップレベルの窓。タスクバーにボタンが出る）。
fn create_window() -> Result<HWND, String> {
    // SAFETY: 自分の実行ファイルのモジュール
    let instance = unsafe { GetModuleHandleW(None) }
        .map_err(|e| super::sys::win_err("GetModuleHandleW", &e))?;
    // タイトルバーとタスクバーのアイコン（作れなくても窓は作る）
    let (icon, icon_sm) = class_icons();
    let class = WNDCLASSEXW {
        cbSize: size_of::<WNDCLASSEXW>() as u32,
        lpfnWndProc: Some(window_proc),
        hInstance: instance.into(),
        hIcon: icon,
        hIconSm: icon_sm,
        // SAFETY: システムの共有のカーソルを読むだけ
        hCursor: unsafe { LoadCursorW(None, IDC_ARROW) }.unwrap_or_default(),
        lpszClassName: CLASS,
        ..Default::default()
    };
    // SAFETY: class は呼び出しのあいだ生きている。2 回目の登録の失敗は、作る窓に影響しない
    unsafe { RegisterClassExW(&class) };
    let title = HSTRING::from(TITLE);
    // SAFETY: クラスは上で登録した。title は呼び出しのあいだ生きている
    let hwnd = unsafe {
        CreateWindowExW(
            WS_EX_APPWINDOW,
            CLASS,
            PCWSTR(title.as_ptr()),
            // 大きさは変えさせない（最大化もしない）。閉じるボタンは出す
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WIDTH,
            HEIGHT,
            None,
            None,
            Some(instance.into()),
            None,
        )
    }
    .map_err(|e| super::sys::win_err("CreateWindowExW", &e))?;
    // タイトルバーの配色を承認の画面に合わせる（#289）
    apply_caption_theme(hwnd);
    // 表示先のモニターの DPI に合わせる（作った時点の大きさは 96 dpi のときのもの）。モニターをまたいだ
    // ときは WM_DPICHANGED で合わせ直す
    // SAFETY: hwnd は今作った窓
    let dpi = unsafe { GetDpiForWindow(hwnd) }.max(96) as i32;
    let mut now = RECT::default();
    // SAFETY: 同上。now は呼び出しのあいだ生きている
    let _ = unsafe { GetWindowRect(hwnd, &mut now) };
    place_in_work_area(
        hwnd,
        RECT {
            left: now.left,
            top: now.top,
            right: now.left + WIDTH * dpi / 96,
            bottom: now.top + HEIGHT * dpi / 96,
        },
    );
    Ok(hwnd)
}

/// 窓のクラスのアイコン（大・小）。
///
/// クラスは登録したままプロセスの終わりまで残り、そのあいだハンドルを参照するので、一度だけ作って
/// 生かしておく（作れなければ既定のアイコン）。
fn class_icons() -> (HICON, HICON) {
    static ICONS: OnceLock<(usize, usize)> = OnceLock::new();
    let (big, small) = ICONS.get_or_init(|| {
        (
            make_icon(approval_chrome::ICON_SIZES[0]).map_or(0, |h| h.0 as usize),
            make_icon(approval_chrome::ICON_SIZES[1]).map_or(0, |h| h.0 as usize),
        )
    });
    (
        HICON(*big as *mut core::ffi::c_void),
        HICON(*small as *mut core::ffi::c_void),
    )
}

/// `size` × `size` のアイコンを作る（作れなければ `None`。窓は既定のアイコンで作る）。
fn make_icon(size: u32) -> Option<HICON> {
    let pixels = approval_chrome::icon_bgra(size);
    let mask = approval_chrome::icon_mask(size);
    if pixels.len() != (size * size * 4) as usize || mask.is_empty() {
        return None;
    }
    // SAFETY: ヘッダーと画素のバッファは呼び出しのあいだ生きている。作ったビットマップは、アイコンに
    // 写したあと（または失敗したとき）に消す
    unsafe {
        let info = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: size as i32,
                // 負にすると行は上から下（icon_bgra の並びのまま写せる）
                biHeight: -(size as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
        let Ok(color) = CreateDIBSection(None, &info, DIB_RGB_COLORS, &mut bits, None, 0) else {
            return None;
        };
        if bits.is_null() {
            let _ = DeleteObject(color.into());
            return None;
        }
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits.cast::<u8>(), pixels.len());
        let mask_bitmap = CreateBitmap(size as i32, size as i32, 1, 1, Some(mask.as_ptr().cast()));
        if mask_bitmap.is_invalid() {
            let _ = DeleteObject(color.into());
            return None;
        }
        let icon_info = ICONINFO {
            fIcon: BOOL(1),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bitmap,
            hbmColor: color,
        };
        let icon = CreateIconIndirect(&icon_info);
        // アイコンはビットマップを写して持つので、どちらも消す
        let _ = DeleteObject(mask_bitmap.into());
        let _ = DeleteObject(color.into());
        icon.ok()
    }
}

/// タイトルバーの配色を承認の画面に合わせる（#289）。
///
/// DWM の属性は OS の版で対応が違い、対応していない属性は失敗するだけ。失敗は捨てて、窓の作成や
/// 既存の動作には影響させない。
fn apply_caption_theme(hwnd: HWND) {
    let dark = prefers_dark();
    // DWMWA_USE_IMMERSIVE_DARK_MODE は BOOL（i32）、色の属性は COLORREF（u32）
    let dark_mode: i32 = if dark { 1 } else { 0 };
    let caption = approval_chrome::caption_color(dark);
    let text = approval_chrome::text_color(dark);
    let border = approval_chrome::border_color(dark);
    // SAFETY: hwnd はこのスレッドの窓。渡す値は呼び出しのあいだ生きている
    unsafe {
        let _ = DwmSetWindowAttribute(
            hwnd,
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            &dark_mode as *const i32 as *const core::ffi::c_void,
            size_of::<i32>() as u32,
        );
        for (attribute, color) in [
            (DWMWA_CAPTION_COLOR, caption),
            (DWMWA_TEXT_COLOR, text),
            (DWMWA_BORDER_COLOR, border),
        ] {
            let _ = DwmSetWindowAttribute(
                hwnd,
                attribute,
                &color as *const u32 as *const core::ffi::c_void,
                size_of::<u32>() as u32,
            );
        }
    }
}

/// アプリの配色が暗いか（Windows の設定。読めなければ明るいとする）。
fn prefers_dark() -> bool {
    const PERSONALIZE: PCWSTR = w!(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let mut light = 1u32;
    let mut len = size_of::<u32>() as u32;
    // SAFETY: light は 4 バイト。len はその長さ。値の名前は固定の NUL 終端の文字列
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PERSONALIZE,
            w!("AppsUseLightTheme"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut light as *mut u32 as *mut core::ffi::c_void),
            Some(&mut len),
        )
    };
    rc.is_ok() && light == 0
}

/// `WM_SETTINGCHANGE` の `lparam` が指す節の名前が `name` か（NUL 終端の UTF-16 を、`name` の長さまで読む）。
fn setting_section_is(lparam: LPARAM, name: &str) -> bool {
    if lparam.0 == 0 {
        return false;
    }
    let ptr = lparam.0 as *const u16;
    let mut i = 0;
    for expected in name.encode_utf16() {
        // SAFETY: WM_SETTINGCHANGE の lparam は NUL 終端の文字列を指す（メッセージの仕様）。
        // i 文字目までは、前の回で NUL でないことを確かめている
        if unsafe { *ptr.add(i) } != expected {
            return false;
        }
        i += 1;
    }
    // SAFETY: 同上。name と同じ長さの位置まで、NUL でないことを確かめてきた
    unsafe { *ptr.add(i) == 0 }
}

/// 環境とコントローラーを作り、設定とハンドラーを付けて、承認の画面を開く。
fn attach(hwnd: HWND, dump_folder: &mut Option<String>) -> Result<(), String> {
    let environment = create_environment()?;
    *dump_folder = failure_report_folder(&environment);
    let controller = create_controller(&environment, hwnd)?;
    // SAFETY: このスレッドで作ったコントローラー
    let webview = unsafe { controller.CoreWebView2() }
        .map_err(|e| wv_err("ICoreWebView2Controller::CoreWebView2", &e))?;
    apply_settings(&webview)?;
    let raw = hwnd.0 as isize;
    let hooks = Hooks {
        // WebView2 を続けられない：本人確認の前なら TaskDialog に戻す（設計書の 10）
        on_fatal: Rc::new(move |reason: &str| fall_back(raw, reason)),
        verbose: false,
    };
    add_handlers(
        &webview,
        &environment,
        &Counters::default(),
        &hooks,
        APPROVAL_ASSETS,
    )?;
    add_message_handler(&webview, raw)?;
    with_state(|st| st.webview = Some(webview.clone()));
    CONTROLLER.with(|c| *c.borrow_mut() = Some(controller));
    fit_controller(hwnd);
    // SAFETY: ENTRY_URL は固定の文字列
    unsafe { webview.Navigate(&windows_wv::core::HSTRING::from(ENTRY_URL)) }
        .map_err(|e| wv_err("ICoreWebView2::Navigate", &e))
}

/// 文面を出したあと（`Shown`・`Verifying`）なら、WebView2 にフォーカスを移す知らせを送る。
fn focus_if_shown(raw: isize) {
    let shown =
        with_state(|st| matches!(st.phase, Phase::Shown | Phase::Verifying)).unwrap_or(false);
    if shown {
        post(raw, WM_FOCUS, 0);
    }
}

/// 窓を、窓のあるモニターの作業領域に収まる位置と大きさにする（高 DPI の小さいモニターで、下端の
/// ボタンが画面の外に出ないように）。`rect` は置きたい位置と大きさ。
fn place_in_work_area(hwnd: HWND, rect: RECT) {
    let (mut x, mut y) = (rect.left, rect.top);
    let (mut w, mut h) = (rect.right - rect.left, rect.bottom - rect.top);
    // SAFETY: hwnd はこのスレッドの窓
    let monitor = unsafe { MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST) };
    let mut info = MONITORINFO {
        cbSize: size_of::<MONITORINFO>() as u32,
        ..Default::default()
    };
    // SAFETY: info は呼び出しのあいだ生きている
    if unsafe { GetMonitorInfoW(monitor, &mut info) }.as_bool() {
        let work = info.rcWork;
        w = w.min(work.right - work.left);
        h = h.min(work.bottom - work.top);
        x = x.clamp(work.left, work.right - w);
        y = y.clamp(work.top, work.bottom - h);
    }
    // SAFETY: hwnd はこのスレッドの窓
    let _ = unsafe { SetWindowPos(hwnd, None, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE) };
}

/// 窓に知らせを送る（窓が既に無ければ失敗するだけ）。
fn post(raw: isize, msg: u32, wparam: usize) -> bool {
    // SAFETY: 窓が既に無ければ PostMessageW が失敗するだけ
    unsafe {
        PostMessageW(
            Some(HWND(raw as *mut core::ffi::c_void)),
            msg,
            WPARAM(wparam),
            LPARAM(0),
        )
    }
    .is_ok()
}

/// 窓を閉じる理由を決め、閉じる知らせを送る。`Loading`・`Shown` のときだけ決められる。
fn decide(raw: isize, end: End) {
    let decided = with_state(|st| {
        if !matches!(st.phase, Phase::Loading | Phase::Shown) {
            return false;
        }
        st.phase = match end {
            End::Fallback(_) => Phase::FallingBack,
            _ => Phase::Closing,
        };
        st.end = Some(end);
        true
    })
    .unwrap_or(false);
    if decided {
        post(raw, WM_END, 0);
    }
}

/// TaskDialog に戻すことを予約する（本人確認の前だけ。始めたあとは続ける）。
fn fall_back(raw: isize, reason: &str) {
    decide(raw, End::Fallback(reason.to_string()));
}

/// 画面に JSON を送る（文面を含まないもの）。
fn post_plain(webview: &ICoreWebView2, json: &str) -> bool {
    // SAFETY: このスレッドで作った WebView。文字列は呼び出しのあいだ生きている
    unsafe { webview.PostWebMessageAsJson(&windows_wv::core::HSTRING::from(json)) }.is_ok()
}

/// 画面に送る文面（6-2 の `show`）。`ConfirmText` の行を借りて組み立て、写しを作らない。
#[derive(Serialize)]
struct ShowMessage<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    heading: &'a str,
    lines: Vec<&'a str>,
    approve: &'a str,
    timed: Option<&'a str>,
}

/// 文面（`show`）を送る。JSON と UTF-16 のバッファは先に容量を取ってから書き、取り直しが起きていない
/// ことを確かめ、送ったら消す（設計書の 6-1）。送れなければ `false`。
fn post_show(webview: &ICoreWebView2, text: &ConfirmText) -> bool {
    let message = ShowMessage {
        kind: "show",
        heading: &text.heading,
        lines: text.body.split('\n').collect(),
        approve: &text.approve_label,
        timed: text.timed_label.as_deref(),
    };
    // JSON のエスケープで 1 バイトは最大 6 バイトになる（`\u001f`）。行の区切りと固定の部分の余裕を足す
    let text_len = text.heading.len()
        + text.body.len()
        + text.approve_label.len()
        + text.timed_label.as_ref().map_or(0, String::len);
    let cap = text_len * 6 + message.lines.len() * 4 + 256;
    let mut json = Zeroizing::new(Vec::<u8>::with_capacity(cap));
    if serde_json::to_writer(&mut *json, &message).is_err() || json.capacity() != cap {
        return false;
    }
    // UTF-16 のコード単位の数は、UTF-8 のバイト数を超えない。終端の NUL の分を足す
    let wide_cap = json.len() + 1;
    let mut wide = Zeroizing::new(Vec::<u16>::with_capacity(wide_cap));
    let Ok(s) = std::str::from_utf8(&json) else {
        return false;
    };
    wide.extend(s.encode_utf16());
    wide.push(0);
    if wide.capacity() != wide_cap {
        return false;
    }
    // SAFETY: wide は NUL で終わり、呼び出しのあいだ生きている
    unsafe { webview.PostWebMessageAsJson(WvPcwstr(wide.as_ptr())) }.is_ok()
}

/// ガードを始め直す（世代を 1 増やす）。送る `guard` の JSON を返す。
fn restart_guard(st: &mut State) -> String {
    st.generation += 1;
    st.guard_since = Instant::now();
    st.armed = false;
    format!(r#"{{"type":"guard","gen":{}}}"#, st.generation)
}

/// 画面からのメッセージを受ける。
fn add_message_handler(webview: &ICoreWebView2, raw: isize) -> Result<(), String> {
    let handler = WebMessageReceivedEventHandler::create(Box::new(move |_, args| {
        let Some(args) = args else { return Ok(()) };
        // SAFETY: 窓のスレッドで呼ばれるイベントの引数
        let source = uri_of(|p| unsafe { args.Source(p) });
        if !source.starts_with(&format!("{ORIGIN}/")) {
            return Ok(());
        }
        // SAFETY: 同上
        let json = uri_of(|p| unsafe { args.WebMessageAsJson(p) });
        let Ok(message) = serde_json::from_str::<serde_json::Value>(&json) else {
            return Ok(());
        };
        match message["type"].as_str() {
            Some("ready") => on_ready(raw),
            Some("choose") => on_choose(raw, &message),
            _ => {}
        }
        Ok(())
    }));
    let mut token = 0i64;
    // SAFETY: このスレッドで作った WebView
    unsafe { webview.add_WebMessageReceived(&handler, &mut token) }
        .map_err(e("add_WebMessageReceived"))
}

/// 画面の準備ができた：文面を送り、ガードを始め、フォーカスを WebView2 に移す。
fn on_ready(raw: isize) {
    // 状態を借りたまま WebView2 の API を呼ばないよう、要るものを写してから送る。文面の写し
    // （ConfirmText）は、落とすときに本文を消去する
    let ready = with_state(|st| {
        if st.phase != Phase::Loading {
            return None;
        }
        st.phase = Phase::Shown;
        let guard = restart_guard(st);
        Some((st.webview.clone(), guard, st.text.clone()))
    })
    .flatten();
    let Some((Some(webview), guard, text)) = ready else {
        return;
    };
    if !post_show(&webview, &text) || !post_plain(&webview, &guard) {
        // 戻すのは Shown から（decide は Loading・Shown で決められる）
        fall_back(raw, "承認の画面に文面を送れません");
        return;
    }
    post(raw, WM_FOCUS, 0);
}

/// 画面でボタンが押された。
fn on_choose(raw: isize, message: &serde_json::Value) {
    let Some(generation) = message["gen"].as_u64() else {
        return;
    };
    let button = message["button"].as_str();
    enum Next {
        Ignore,
        Deny,
        Timeout,
        Verify { timed: bool },
    }
    let next = with_state(|st| {
        // 今の世代で、ガードの外のときだけ受ける（7-1）
        if st.phase != Phase::Shown
            || generation != st.generation
            || !st.armed
            || st.guard_since.elapsed() < INPUT_GUARD
        {
            return Next::Ignore;
        }
        match button {
            Some("deny") => Next::Deny,
            Some("approve") | Some("timed") => {
                let timed = button == Some("timed");
                // 出していない［時間付き］は捨てる
                if timed && st.text.timed_label.is_none() {
                    return Next::Ignore;
                }
                // 本人確認に進む直前に、時間切れを確かめる（K3）
                if Instant::now() >= st.deadline || st.created.elapsed() >= super::confirm::TIMEOUT
                {
                    return Next::Timeout;
                }
                Next::Verify { timed }
            }
            _ => Next::Ignore,
        }
    })
    .unwrap_or(Next::Ignore);
    match next {
        Next::Ignore => {}
        Next::Deny => decide(raw, End::Denied("canceled")),
        Next::Timeout => decide(raw, End::Denied("timeout")),
        Next::Verify { timed } => start_verify(raw, timed),
    }
}

/// 本人確認を始める：画面のボタンを押せなくし、最前面の指定を外し、別のスレッドで本人確認の関数を呼ぶ。
fn start_verify(raw: isize, timed: bool) {
    let taken = with_state(|st| {
        let verify = st.verify.take()?;
        st.phase = Phase::Verifying;
        Some((verify, Arc::clone(&st.verify_done), st.webview.clone()))
    })
    .flatten();
    let Some((verify, done, webview)) = taken else {
        return;
    };
    if let Some(webview) = webview {
        post_plain(&webview, r#"{"type":"verifying"}"#);
    }
    let hwnd = HWND(raw as *mut core::ffi::c_void);
    // 親を指定できない Windows Hello が、この窓の下に隠れないように（K2）
    // SAFETY: hwnd はこのスレッドの窓
    let _ = unsafe {
        SetWindowPos(
            hwnd,
            Some(HWND_NOTOPMOST),
            0,
            0,
            0,
            0,
            SWP_NOMOVE | SWP_NOSIZE,
        )
    };
    let spawned = std::thread::Builder::new()
        .name("serk-confirm-verify".into())
        .spawn(move || {
            // 本人確認の関数がパニックしても、終わった印を立てて窓に知らせる（閉じないと承認が止まる）
            let _finished = Finished { flag: done, raw };
            verify(HWND(raw as *mut core::ffi::c_void), timed)
        });
    match spawned {
        Ok(worker) => {
            with_state(|st| st.worker = Some(worker));
        }
        Err(_) => {
            // 利用者の拒否ではないので、呼び出し側が内部エラーにする
            with_state(|st| {
                st.phase = Phase::Closing;
                st.end = Some(End::Denied("worker_failed"));
            });
            post(raw, WM_END, 0);
        }
    }
}

/// 本人確認のスレッドが終わる（戻る・パニックする）ときに、印を立てて窓に知らせる。
struct Finished {
    flag: Arc<AtomicBool>,
    raw: isize,
}

impl Drop for Finished {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        post(self.raw, WM_VERIFIED, 0);
    }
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

/// ガードを始め直し、画面に `guard` を送る（キーボードや切り替えで前面になった。K5）。
fn rearm(raw: isize) {
    let r = with_state(|st| match st.phase {
        Phase::Shown => Some((restart_guard(st), st.webview.clone())),
        // 読み込みのあいだも、窓の側のガード（×・Alt+F4・Esc）は始め直す。画面にはまだ送らない
        // （`ready` のときにガードを始め直して送る）
        Phase::Loading => {
            restart_guard(st);
            None
        }
        _ => None,
    })
    .flatten();
    if let Some((guard, Some(webview))) = r {
        if !post_plain(&webview, &guard) {
            fall_back(raw, "承認の画面にガードを送れません");
        }
    }
}

/// 見回り：`ready` の待ち、時間切れ、ガードを明ける、本人確認の終わりの取りこぼし。
fn tick(raw: isize) {
    enum Next {
        None,
        Fallback,
        Timeout,
        Arm(String, Option<ICoreWebView2>),
        Verified,
    }
    let next = with_state(|st| match st.phase {
        Phase::Loading if st.created.elapsed() >= READY_TIMEOUT => Next::Fallback,
        Phase::Loading | Phase::Shown if Instant::now() >= st.deadline => Next::Timeout,
        Phase::Shown if !st.armed && st.guard_since.elapsed() >= INPUT_GUARD => {
            st.armed = true;
            Next::Arm(
                format!(r#"{{"type":"armed","gen":{}}}"#, st.generation),
                st.webview.clone(),
            )
        }
        Phase::Verifying if st.verify_done.load(Ordering::Acquire) => Next::Verified,
        _ => Next::None,
    })
    .unwrap_or(Next::None);
    match next {
        Next::None => {}
        Next::Fallback => fall_back(raw, "承認の画面の準備が 5 秒で終わりません"),
        Next::Timeout => decide(raw, End::Denied("timeout")),
        Next::Arm(json, Some(webview)) => {
            if !post_plain(&webview, &json) {
                fall_back(raw, "承認の画面に armed を送れません");
            }
        }
        Next::Arm(_, None) => {}
        Next::Verified => {
            post(raw, WM_VERIFIED, 0);
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let raw = hwnd.0 as isize;
    match msg {
        WM_SIZE => {
            fit_controller(hwnd);
            LRESULT(0)
        }
        WM_DPICHANGED => {
            // Windows が勧める位置と大きさにし、WebView2 の表示領域を合わせる
            // SAFETY: WM_DPICHANGED の lparam は、勧める矩形（RECT）を指す
            let rect = unsafe { *(lparam.0 as *const RECT) };
            // 移った先のモニターの作業領域にも収める
            place_in_work_area(hwnd, rect);
            fit_controller(hwnd);
            LRESULT(0)
        }
        WM_KEYDOWN if wparam.0 == usize::from(VK_ESCAPE.0) => {
            // 読み込みのあいだは画面がまだ Esc を受けないので、窓で受ける。リピート（ほかのアプリで押し
            // 続けていたキー）と、ガードのあいだの押下は捨てる（K5・K6）
            let repeat = lparam.0 & (1 << 30) != 0;
            let ok = !repeat
                && with_state(|st| {
                    st.phase == Phase::Loading && st.guard_since.elapsed() >= INPUT_GUARD
                })
                .unwrap_or(false);
            if ok {
                decide(raw, End::Denied("canceled"));
            }
            LRESULT(0)
        }
        WM_TIMER if wparam.0 == TICK_TIMER => {
            tick(raw);
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            // アプリの明暗のテーマが変わったら、タイトルバーの色を付け直す
            if setting_section_is(lparam, "ImmersiveColorSet") {
                apply_caption_theme(hwnd);
            }
            LRESULT(0)
        }
        WM_ACTIVATE => {
            // キーボード（Alt+Tab など）やプログラムで前面になった。マウスのクリック（WA_CLICKACTIVE）では
            // 始め直さない（そのクリックでボタンを押せるように）
            let state = (wparam.0 & 0xffff) as u32;
            if state == WA_ACTIVE {
                rearm(raw);
            }
            // SAFETY: 既定の処理に渡す（キーボードのフォーカスの扱いなど）
            let r = unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) };
            // 既定の処理は親の窓にフォーカスを置くので、文面を出したあとなら WebView2 に戻す（ガードは保つ）
            if state == WA_ACTIVE || state == WA_CLICKACTIVE {
                focus_if_shown(raw);
            }
            r
        }
        WM_SETFOCUS => {
            // 親の窓がフォーカスを受けたら、文面を出したあとなら WebView2 に渡す
            focus_if_shown(raw);
            LRESULT(0)
        }
        WM_FOCUS => {
            // 親の窓がフォーカスを持ったままだと、キー入力が WebView2 に届かない（設計書の 4-1）
            let controller = CONTROLLER.with(|c| c.borrow().clone());
            if let Some(controller) = controller {
                use webview2_com::Microsoft::Web::WebView2::Win32::COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC;
                // SAFETY: このスレッドで作ったコントローラー
                let _ =
                    unsafe { controller.MoveFocus(COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC) };
            }
            LRESULT(0)
        }
        WM_VERIFIED => {
            let verified = with_state(|st| {
                if st.phase != Phase::Verifying {
                    return false;
                }
                st.phase = Phase::Closing;
                st.end = Some(End::Verified);
                true
            })
            .unwrap_or(false);
            if verified {
                close_window(hwnd);
            }
            LRESULT(0)
        }
        WM_END => {
            close_window(hwnd);
            LRESULT(0)
        }
        WM_CLOSE => {
            // ×・Alt+F4：本人確認のあいだと、ガードのあいだは受けない（K2・K5）。ほかは拒否
            let guarded = with_state(|st| {
                !matches!(st.phase, Phase::Loading | Phase::Shown)
                    || st.guard_since.elapsed() < INPUT_GUARD
            })
            .unwrap_or(false);
            if !guarded {
                decide(raw, End::Denied("canceled"));
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            // SAFETY: hwnd はこの窓
            let _ = unsafe { KillTimer(Some(hwnd), TICK_TIMER) };
            // SAFETY: このスレッドのメッセージのループを終える
            unsafe { PostQuitMessage(0) };
            LRESULT(0)
        }
        // SAFETY: ほかのメッセージは既定の処理に渡す
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// コントローラーを先に閉じ、それから窓を壊す（WebView2 のコールバックの外で呼ぶ）。
fn close_window(hwnd: HWND) {
    with_state(|st| st.webview = None);
    close_controller();
    // SAFETY: hwnd はこのスレッドの窓
    let _ = unsafe { DestroyWindow(hwnd) };
}

/// WebView2 のクラッシュダンプのフォルダの中身を消す（設計書の 13）。
///
/// 消すのは、serk の WebView2 のユーザーデータのフォルダ（`%LOCALAPPDATA%\serk\webview2`）の下にある
/// ときだけ。消せなくても、確認の結果には影響させない。
fn clear_dumps(folder: &str) {
    let local = std::env::var("LOCALAPPDATA").unwrap_or_default();
    let Some(root) = user_data_folder(&local) else {
        return;
    };
    let (Ok(root), Ok(folder)) = (std::fs::canonicalize(&root), std::fs::canonicalize(folder))
    else {
        return;
    };
    if !folder.starts_with(&root) || folder == root {
        return;
    }
    let Ok(entries) = std::fs::read_dir(&folder) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let _ = match entry.file_type() {
            Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
            Ok(_) => std::fs::remove_file(&path),
            Err(_) => Ok(()),
        };
    }
}
