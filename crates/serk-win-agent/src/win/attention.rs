//! 確認のウィンドウ（[`super::confirm`]）に利用者の目を向け、ほかのアプリに打ったキーで押されないようにする（#88）。
//!
//! サービスモードの承認ヘルパーは、WSL の CLI → ブリッジ → ヘルパーの順に起動される。WSL から
//! 起動されたプロセスは前面に出る権利を持たないことがあり、ブリッジが `AllowSetForegroundWindow` で
//! 権利を分けても、ブリッジ自身が持っていなければ分けられない。そのときは次のようにする。
//!
//! - z 順の一番上に置く（前面に出られなくても、利用者の目に見える）
//! - タスクバーのボタンを点滅させ、通知領域のアイコンから通知（Windows 10 以降はトースト）を出す。
//!   通知かアイコンをクリックしたら、確認のウィンドウを前面に出す（クリックで、シェルが前面に出る
//!   権利を分ける）
//!
//! 前面の権利を持つプロセスの入力のキューにつなぐ `AttachThreadInput` や、キー入力を送って権利を
//! 得るやり方は採らない。利用者がほかのアプリに打っている最中にキーボードのフォーカスを奪い、
//! 打ったキーが確認のウィンドウに入りやすくなるため。
//!
//! また、ウィンドウが出た直後と、キーボードや切り替えで前面になった直後の [`INPUT_GUARD`] のあいだは、
//! ボタンが押されても受け付けない（ほかのアプリで打っていた Enter・Esc・スペースで、承認や拒否に
//! ならないように）。マウスのクリックで前面にしたとき（`WA_CLICKACTIVE`）は、そのクリックで
//! ボタンを押せるよう、受け付けない時間を始め直さない。
//!
//! 時間だけでは、ほかのアプリで押し続けていたキーのリピートが、その時間を過ぎてから入る。そこで、
//! このスレッドのメッセージのフック（`WH_GETMESSAGE`。ほかのプロセスには掛けない）で、Enter・Esc・
//! スペースのうち、受け付ける時間になってから確認のウィンドウで押し直していないキーの押下・
//! リピート・離した入力を捨てる。確認のウィンドウが非アクティブになったら、押したキーの記録を消す。

use std::cell::RefCell;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::Threading::GetCurrentThreadId;
use windows::Win32::UI::Shell::{
    DefSubclassProc, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_INFO, NIM_ADD,
    NIM_DELETE, NIM_SETVERSION, NIN_BALLOONUSERCLICK, NIN_SELECT, NINF_KEY, NOTIFYICON_VERSION_4,
    NOTIFYICONDATAW, NOTIFYICONDATAW_0, RemoveWindowSubclass, SetWindowSubclass, Shell_NotifyIconW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GetForegroundWindow,
    HHOOK, HWND_TOPMOST, IDI_INFORMATION, LoadIconW, MSG, PM_REMOVE, SWP_NOMOVE, SWP_NOSIZE,
    SetForegroundWindow, SetWindowPos, SetWindowsHookExW, UnhookWindowsHookEx, WA_ACTIVE,
    WA_INACTIVE, WH_GETMESSAGE, WM_ACTIVATE, WM_APP, WM_KEYDOWN, WM_KEYUP, WM_NCDESTROY,
};

/// ウィンドウが出た直後・前面になった直後に、ボタンを受け付けない時間。
pub const INPUT_GUARD: Duration = Duration::from_millis(700);

/// サブクラスの ID（このモジュールが付けるものを見分ける）。
const SUBCLASS_ID: usize = 0x5345_524b; // "SERK"
/// 通知領域のアイコンの ID。
const ICON_ID: u32 = 1;
/// 通知領域のアイコンからの知らせ。
const NOTIFY_MSG: u32 = WM_APP + 0x58;

/// 押し続けたキーを捨てる対象（VK_RETURN・VK_ESCAPE・VK_SPACE）。ボタンを押せるキー。
const WATCHED_KEYS: [usize; 3] = [0x0d, 0x1b, 0x20];

/// このスレッドのキーのフックの状態（確認のウィンドウは、出したスレッドで 1 つずつ回す）。
#[derive(Default)]
struct KeyFilter {
    /// 掛けたフック。
    hook: Option<HHOOK>,
    /// 確認のウィンドウの [`Attention`]（フックを外すまで生きている）。
    attention: usize,
    /// 受け付ける時間になってから押された（押し直された）キー。
    fresh: Vec<usize>,
}

thread_local! {
    static KEY_FILTER: RefCell<KeyFilter> = RefCell::default();
}

const NOTIFY_TITLE: &str = "serk の承認";
/// 通知の本文。承認の中身（Vault やアイテムの名前）は、通知の履歴に残るので載せない。
const NOTIFY_TEXT: &str =
    "serk が承認を求めています。この通知か、タスクバーの「serk の承認」をクリックしてください";

/// 確認のウィンドウ 1 つぶんの状態。ウィンドウが閉じるまで生かしておく。
pub struct Attention {
    /// ボタンを受け付けない時間を始めた時刻。
    guard_since: Mutex<Instant>,
    /// 通知領域にアイコンを足したか。
    icon_added: AtomicBool,
}

impl Default for Attention {
    fn default() -> Self {
        Self {
            guard_since: Mutex::new(Instant::now()),
            icon_added: AtomicBool::new(false),
        }
    }
}

impl Attention {
    /// 今がボタンを受け付けない時間か。
    pub fn input_guarded(&self) -> bool {
        self.since().elapsed() < INPUT_GUARD
    }

    fn since(&self) -> Instant {
        *self.guard_since.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn rearm(&self) {
        *self.guard_since.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
    }

    /// 確認のウィンドウができたときに呼ぶ。前面になったことを見張り、前面に出す。出られなかったら
    /// タスクバーのボタンを点滅させ、通知を出す。
    ///
    /// `self` は、`hwnd` が破棄される（`WM_NCDESTROY`）まで動かさずに生かしておくこと。
    pub fn attach(&self, hwnd: HWND) {
        self.rearm();
        // SAFETY: hwnd はこのスレッドが作った確認のウィンドウ。self はウィンドウの破棄まで生きていて、
        // サブクラスは WM_NCDESTROY で外す
        let subclassed = unsafe {
            SetWindowSubclass(
                hwnd,
                Some(subclass),
                SUBCLASS_ID,
                self as *const Self as usize,
            )
        }
        .as_bool();
        // フックはサブクラスの WM_NCDESTROY で外すので、サブクラスを付けられたときだけ掛ける
        if subclassed {
            self.hook_keys();
        }
        // SAFETY: hwnd は今作られた確認のウィンドウ
        unsafe {
            // 前面の権利が無くても、z 順の一番上には置ける（利用者の目に見える）
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOMOVE | SWP_NOSIZE,
            );
            let _ = SetForegroundWindow(hwnd);
            if GetForegroundWindow() == hwnd {
                return;
            }
            let info = FLASHWINFO {
                cbSize: size_of::<FLASHWINFO>() as u32,
                hwnd,
                // 利用者がウィンドウを前面にするまで点滅を続ける
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 0,
                dwTimeout: 0,
            };
            let _ = FlashWindowEx(&info);
        }
        // サブクラスを付けられなければ、アイコンを消す機会が無いので通知は出さない
        if subclassed {
            self.add_icon(hwnd);
        }
    }

    fn hook_keys(&self) {
        // SAFETY: このスレッドだけに掛ける。フックの手続きはこのモジュールの関数で、
        // 外すのは WM_NCDESTROY（self はそれまで生きている）
        let hook = unsafe {
            SetWindowsHookExW(WH_GETMESSAGE, Some(filter_keys), None, GetCurrentThreadId())
        };
        if let Ok(hook) = hook {
            KEY_FILTER.with(|k| {
                *k.borrow_mut() = KeyFilter {
                    hook: Some(hook),
                    attention: self as *const Self as usize,
                    fresh: Vec::new(),
                }
            });
        }
    }

    fn add_icon(&self, hwnd: HWND) {
        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP | NIF_INFO;
        nid.uCallbackMessage = NOTIFY_MSG;
        // SAFETY: システムの共有のアイコンを読むだけ（破棄しない）
        nid.hIcon = unsafe { LoadIconW(None, IDI_INFORMATION) }.unwrap_or_default();
        copy_wide(&mut nid.szTip, NOTIFY_TITLE);
        copy_wide(&mut nid.szInfoTitle, NOTIFY_TITLE);
        copy_wide(&mut nid.szInfo, NOTIFY_TEXT);
        nid.dwInfoFlags = NIIF_INFO;
        nid.Anonymous = NOTIFYICONDATAW_0 {
            uVersion: NOTIFYICON_VERSION_4,
        };
        // SAFETY: nid は呼び出しのあいだ生きている
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
                self.icon_added.store(true, Ordering::Release);
                let _ = Shell_NotifyIconW(NIM_SETVERSION, &nid);
            }
        }
    }

    fn remove_icon(&self, hwnd: HWND) {
        if self.icon_added.swap(false, Ordering::AcqRel) {
            let nid = icon_data(hwnd);
            // SAFETY: nid は呼び出しのあいだ生きている
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
            }
        }
    }
}

fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
    NOTIFYICONDATAW {
        cbSize: size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: hwnd,
        uID: ICON_ID,
        ..Default::default()
    }
}

/// `s` を NUL 終端の UTF-16 で `dst` に写す（入りきらなければ切り詰める）。
fn copy_wide(dst: &mut [u16], s: &str) {
    let Some(max) = dst.len().checked_sub(1) else {
        return;
    };
    let mut n = 0;
    for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(max)) {
        *d = c;
        n += 1;
    }
    dst[n] = 0;
}

unsafe extern "system" fn subclass(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    _id: usize,
    data: usize,
) -> LRESULT {
    // SAFETY: data は attach が渡した Attention で、ウィンドウが破棄されるまで生きている
    let attention = unsafe { &*(data as *const Attention) };
    match msg {
        // キーボード（Alt+Tab など）やプログラムで前面になった。マウスのクリック（WA_CLICKACTIVE）では
        // 始め直さない（そのクリックでボタンを押せるように）
        WM_ACTIVATE if (wparam.0 & 0xffff) as u32 == WA_ACTIVE => attention.rearm(),
        // ほかのウィンドウに移ったら、押したキーの記録を消す（離した入力は、移った先に届く）
        WM_ACTIVATE if (wparam.0 & 0xffff) as u32 == WA_INACTIVE => {
            KEY_FILTER.with(|k| k.borrow_mut().fresh.clear());
        }
        NOTIFY_MSG => {
            // NOTIFYICON_VERSION_4 では、下位 16 ビットが出来事
            let event = (lparam.0 as u32) & 0xffff;
            if matches!(event, NIN_BALLOONUSERCLICK | NIN_SELECT)
                || event == (NIN_SELECT | NINF_KEY)
            {
                // SAFETY: hwnd は確認のウィンドウ。通知のクリックで、シェルが前面に出る権利を分ける
                unsafe {
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        WM_NCDESTROY => {
            attention.remove_icon(hwnd);
            unhook_keys();
            // SAFETY: attach で付けたサブクラスを外す
            unsafe {
                let _ = RemoveWindowSubclass(hwnd, Some(subclass), SUBCLASS_ID);
            }
        }
        _ => {}
    }
    // SAFETY: 受け取ったメッセージを、そのまま次の手続きに渡す
    unsafe { DefSubclassProc(hwnd, msg, wparam, lparam) }
}

fn unhook_keys() {
    let hook = KEY_FILTER.with(|k| std::mem::take(&mut *k.borrow_mut()).hook);
    if let Some(hook) = hook {
        // SAFETY: hook_keys で掛けたフック
        unsafe {
            let _ = UnhookWindowsHookEx(hook);
        }
    }
}

/// `WH_GETMESSAGE` のフック：受け付けない時間に押した Enter・Esc・スペースと、受け付ける時間に
/// なってから押していないそれらのリピートと離した入力を、`WM_NULL` にして捨てる。
unsafe extern "system" fn filter_keys(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // HC_ACTION（0）のときだけ、lparam が MSG を指す
    if code == 0 {
        // SAFETY: WH_GETMESSAGE の HC_ACTION では、lparam は取り出すメッセージ（書き換えてよい）
        let msg = unsafe { &mut *(lparam.0 as *mut MSG) };
        let vk = msg.wParam.0;
        if (msg.message == WM_KEYDOWN || msg.message == WM_KEYUP) && WATCHED_KEYS.contains(&vk) {
            // PM_NOREMOVE の覗き見では、状態を変えずに同じように捨てる
            let removing = wparam.0 as u32 == PM_REMOVE.0;
            // lparam の 30 ビット目：直前にもそのキーが押されていた（リピート）
            let repeat = msg.lParam.0 & (1 << 30) != 0;
            let keep = KEY_FILTER.with(|k| {
                let mut k = k.borrow_mut();
                if k.attention == 0 {
                    return true;
                }
                let fresh = k.fresh.contains(&vk);
                if msg.message == WM_KEYDOWN && !repeat {
                    // SAFETY: attention はフックを外すまで生きている
                    let guarded = unsafe { &*(k.attention as *const Attention) }.input_guarded();
                    // 受け付けない時間の押下は、最初から捨てる（ボタンが押された形のまま残らないように）
                    if guarded {
                        return false;
                    }
                    if removing && !fresh {
                        k.fresh.push(vk);
                    }
                    true
                } else if msg.message == WM_KEYUP {
                    if removing {
                        k.fresh.retain(|&f| f != vk);
                    }
                    fresh
                } else {
                    fresh
                }
            });
            if !keep {
                msg.message = 0; // WM_NULL
            }
        }
    }
    // SAFETY: 受け取ったものを、そのまま次のフックに渡す
    unsafe { CallNextHookEx(None, code, wparam, lparam) }
}
