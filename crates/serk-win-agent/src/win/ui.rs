//! 承認ダイアログの親にする、エージェント自身の非表示ウィンドウと、許可の範囲の選択画面。
//!
//! `GetForegroundWindow` を親にすると、エージェントが常駐していて前面に別のアプリがあるときに、
//! 無関係のアプリの上で本人確認を求めてしまう。そこで、エージェントが自分のウィンドウを持ち、
//! それを Windows Hello のダイアログと選択画面の親にする。ウィンドウは専用のスレッドで作り、
//! そのスレッドでメッセージを回し続ける（親のスレッドが止まっているとダイアログが応答しなくなるため）。

use std::sync::OnceLock;
use std::sync::mpsc;
use std::thread;

use windows::Win32::Foundation::HWND;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DispatchMessageW, GetMessageW, IDNO, IDYES, MB_DEFBUTTON1, MB_ICONQUESTION,
    MB_SETFOREGROUND, MB_TOPMOST, MB_YESNOCANCEL, MSG, MessageBoxW, TranslateMessage,
    WS_EX_TOOLWINDOW, WS_POPUP,
};
use windows::core::{HSTRING, w};

/// 作ったウィンドウのハンドル（スレッドをまたいで持つので整数で持つ）。0 なら作れなかった。
static OWNER: OnceLock<isize> = OnceLock::new();

/// 親にするウィンドウを作るスレッドを起こす（2 回目以降は何もしない）。作れたら真を返す。
pub fn start_owner_window() -> bool {
    *OWNER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<isize>();
        thread::spawn(move || {
            // SAFETY: 定義済みのウィンドウクラス STATIC を使い、表示しない。
            // メッセージのループはこのスレッドで回す
            unsafe {
                let hwnd = CreateWindowExW(
                    WS_EX_TOOLWINDOW,
                    w!("STATIC"),
                    w!("serk-win-agent"),
                    WS_POPUP,
                    0,
                    0,
                    0,
                    0,
                    None,
                    None,
                    None,
                    None,
                );
                let raw = hwnd.map(|h| h.0 as isize).unwrap_or(0);
                let _ = tx.send(raw);
                if raw == 0 {
                    return;
                }
                let mut msg = MSG::default();
                while GetMessageW(&mut msg, None, 0, 0).as_bool() {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            }
        });
        rx.recv().unwrap_or(0)
    }) != 0
}

/// 親にするウィンドウ。作れていなければ `None`。
pub fn owner() -> Option<HWND> {
    OWNER
        .get()
        .copied()
        .filter(|&h| h != 0)
        .map(|h| HWND(h as *mut core::ffi::c_void))
}

/// 許可の範囲の選択の結果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeChoice {
    Once,
    Timed,
    Cancel,
}

/// 今回のみ・時間付き・許可しない、を選ばせる。既定のボタンは今回のみ（［はい］）。
pub fn choose_scope(text: &str) -> ScopeChoice {
    let text = HSTRING::from(text);
    // SAFETY: 文字列は呼び出しのあいだ生きている。親はエージェント自身のウィンドウ
    let r = unsafe {
        MessageBoxW(
            owner(),
            &text,
            w!("serk: 許可の範囲"),
            MB_YESNOCANCEL | MB_ICONQUESTION | MB_DEFBUTTON1 | MB_TOPMOST | MB_SETFOREGROUND,
        )
    };
    if r == IDYES {
        ScopeChoice::Once
    } else if r == IDNO {
        ScopeChoice::Timed
    } else {
        ScopeChoice::Cancel
    }
}
