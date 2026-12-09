//! 承認と解錠の前に出す、serk 自身の確認のウィンドウ（TaskDialog）。
//!
//! エージェントは常駐のプロセスなので、Windows は自分から前面に出ることを許さず、親を
//! 非表示のウィンドウにした Windows Hello のダイアログは、ほかのウィンドウの後ろに出ていた。
//! そこで、先にこのウィンドウを最前面に出し、利用者が中のボタンを押した（そのクリックで
//! エージェントが前面のプロセスになった）あとに、このウィンドウを親にして Windows Hello を開く。
//!
//! - 何の承認か（見出し）と、対象・操作・呼び出し元（本文）を出し、許可の範囲を選ばせる
//! - 前面に出られなかったら、タスクバーのボタンを点滅させる
//! - Windows Hello を開いているあいだは閉じずに残す（閉じると親と前面の権利を失う）
//! - [`TIMEOUT`] のあいだ押されなければ、拒否として閉じる
//!
//! TaskDialog は comctl32 v6 の関数なので、実行ファイルにマニフェスト（`serk-win-agent.manifest`）を
//! 埋め込んでいる。表示の中身は OS に依存しない層（[`crate::engine::ConfirmText`]）が作る。
//! 承認ヘルパー（#41）でも同じ部品を使えるよう、[`confirm`] は承認の中身や Windows Hello の
//! 種類を知らない。本人確認は、ウィンドウを受け取る関数として呼び出し側が渡す。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HWND, LPARAM, S_FALSE, S_OK, WPARAM};
use windows::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOG_NOTIFICATIONS, TASKDIALOGCONFIG, TDE_MAIN_INSTRUCTION,
    TDF_ALLOW_DIALOG_CANCELLATION, TDF_CALLBACK_TIMER, TDM_CLICK_BUTTON, TDM_ENABLE_BUTTON,
    TDM_SET_ELEMENT_TEXT, TDN_BUTTON_CLICKED, TDN_CREATED, TDN_DESTROYED, TDN_TIMER,
    TaskDialogIndirect,
};
use windows::Win32::UI::WindowsAndMessaging::{
    FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GetForegroundWindow, HWND_NOTOPMOST,
    HWND_TOPMOST, IDCANCEL, PostMessageW, SWP_NOMOVE, SWP_NOSIZE, SendMessageW,
    SetForegroundWindow, SetWindowPos,
};
use windows::core::{HRESULT, HSTRING, PCWSTR};

use crate::engine::ConfirmText;

/// ボタンが押されないまま、拒否として閉じるまでの時間。承認の要求が溜まらないようにする。
pub const TIMEOUT: Duration = Duration::from_secs(crate::protocol::CONFIRM_TIMEOUT_SECS);

const ID_APPROVE: i32 = 100;
const ID_TIMED: i32 = 101;
const ID_DENY: i32 = 102;

/// ウィンドウのタイトル。
const TITLE: &str = "serk の承認";
/// 本人確認のあいだの見出し。
const VERIFYING: &str = "Windows Hello で本人確認しています";
const DENY_LABEL: &str = "拒否";

/// 確認のウィンドウの結果。
#[derive(Debug)]
pub enum Outcome<T> {
    /// 承認のボタンが押され、本人確認の関数が `result` を返した（時間付きを選んだかは、
    /// 本人確認の関数が受け取る）。
    Approved { result: T },
    /// 拒否・閉じた（`"canceled"`）か、時間切れ（`"timeout"`）か、本人確認のスレッドを
    /// 起動できなかった（`"worker_failed"`）。
    Denied(&'static str),
}

/// 本人確認の関数。確認のウィンドウ（親にする）と、時間付きを選んだかを受け取る。
type Verify<T> = Box<dyn FnOnce(HWND, bool) -> T + Send + 'static>;

/// ウィンドウのスレッドと、本人確認のスレッドで分け合う状態。
struct State<T: Send + 'static> {
    /// まだ本人確認を始めていなければ `Some`。
    verify: Option<Verify<T>>,
    /// 本人確認のスレッド。
    worker: Option<JoinHandle<T>>,
    /// 本人確認が終わったか（本人確認のスレッドが立てる）。
    finished: Arc<AtomicBool>,
    /// 閉じた理由（拒否・時間切れ）。
    denied: Option<&'static str>,
    /// ウィンドウを作った時刻（承認のボタンの時点で時間切れを確かめる）。
    created: Option<Instant>,
    /// 本人確認のあいだの見出し（ウィンドウが閉じるまで生かしておく）。
    verifying: HSTRING,
}

/// 確認のウィンドウを出し、承認のボタンが押されたら `verify` で本人確認する。
///
/// 呼んだスレッドでウィンドウのメッセージを回す（閉じるまで戻らない）。本人確認は別の
/// スレッドで走らせ、そのあいだもウィンドウは応答を続ける（親のスレッドが止まると、
/// Windows Hello のダイアログが応答しなくなるため）。
///
/// ウィンドウを出せなかったら `Err`（comctl32 v6 が読めないなど）。
pub fn confirm<T, F>(text: &ConfirmText, verify: F) -> Result<Outcome<T>, String>
where
    T: Send + 'static,
    F: FnOnce(HWND, bool) -> T + Send + 'static,
{
    let title = HSTRING::from(TITLE);
    let heading = HSTRING::from(text.heading.as_str());
    let body = HSTRING::from(text.body.as_str());
    let approve = HSTRING::from(text.approve_label.as_str());
    let timed = text.timed_label.as_deref().map(HSTRING::from);
    let deny = HSTRING::from(DENY_LABEL);
    let mut buttons = vec![TASKDIALOG_BUTTON {
        nButtonID: ID_APPROVE,
        pszButtonText: PCWSTR(approve.as_ptr()),
    }];
    if let Some(t) = &timed {
        buttons.push(TASKDIALOG_BUTTON {
            nButtonID: ID_TIMED,
            pszButtonText: PCWSTR(t.as_ptr()),
        });
    }
    buttons.push(TASKDIALOG_BUTTON {
        nButtonID: ID_DENY,
        pszButtonText: PCWSTR(deny.as_ptr()),
    });

    let state = Mutex::new(State::<T> {
        verify: Some(Box::new(verify)),
        worker: None,
        finished: Arc::new(AtomicBool::new(false)),
        denied: None,
        created: None,
        verifying: HSTRING::from(VERIFYING),
    });
    let config = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        // 親なし：タスクバーにボタンが出る（前面に出られないときに点滅させる）
        hwndParent: HWND::default(),
        dwFlags: TDF_ALLOW_DIALOG_CANCELLATION | TDF_CALLBACK_TIMER,
        pszWindowTitle: PCWSTR(title.as_ptr()),
        pszMainInstruction: PCWSTR(heading.as_ptr()),
        pszContent: PCWSTR(body.as_ptr()),
        cButtons: buttons.len() as u32,
        pButtons: buttons.as_ptr(),
        // 既定は［拒否］。ウィンドウがキーボードのフォーカスを取ったときに、ほかのアプリに
        // 打つつもりの Enter で承認しないように（承認のボタンは利用者が選んで押す）
        nDefaultButton: ID_DENY,
        pfCallback: Some(callback::<T>),
        lpCallbackData: &state as *const Mutex<State<T>> as isize,
        ..Default::default()
    };
    // SAFETY: config が指す文字列・ボタン・状態は、TaskDialogIndirect が戻るまでこの関数の中で
    // 生きている。コールバックは同じスレッドで、戻るまでのあいだにだけ呼ばれる
    let shown = unsafe { TaskDialogIndirect(&config, None, None, None) };

    let mut s = lock(&state);
    // 本人確認を始めていたら、終わるのを待つ（ウィンドウが先に閉じることは無いが、念のため）
    if let Some(worker) = s.worker.take() {
        return match worker.join() {
            Ok(result) => Ok(Outcome::Approved { result }),
            Err(_) => Err("本人確認のスレッドが異常終了しました".into()),
        };
    }
    shown.map_err(|e| super::sys::win_err("TaskDialogIndirect", &e))?;
    Ok(Outcome::Denied(s.denied.unwrap_or("canceled")))
}

fn lock<T: Send + 'static>(m: &Mutex<State<T>>) -> std::sync::MutexGuard<'_, State<T>> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// 前面に出し、出られなかったらタスクバーのボタンを点滅させる。
fn bring_to_front(hwnd: HWND) {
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
        if GetForegroundWindow() != hwnd {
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
    }
}

/// 本人確認のあいだ、ボタンを押せなくし、見出しを変える。
fn show_verifying(hwnd: HWND, verifying: &HSTRING) {
    // SAFETY: hwnd は確認のウィンドウ。verifying はウィンドウが閉じるまで State が持つ
    unsafe {
        for id in [ID_APPROVE, ID_TIMED, ID_DENY] {
            SendMessageW(
                hwnd,
                TDM_ENABLE_BUTTON.0 as u32,
                Some(WPARAM(id as usize)),
                Some(LPARAM(0)),
            );
        }
        SendMessageW(
            hwnd,
            TDM_SET_ELEMENT_TEXT.0 as u32,
            Some(WPARAM(TDE_MAIN_INSTRUCTION.0 as usize)),
            Some(LPARAM(verifying.as_ptr() as isize)),
        );
    }
}

/// 本人確認のスレッドが終わる（戻る・パニックする）ときに、終わった印を立ててウィンドウを閉じる。
struct Finished {
    flag: Arc<AtomicBool>,
    hwnd: HWND,
}

impl Drop for Finished {
    fn drop(&mut self) {
        self.flag.store(true, Ordering::Release);
        post_close(self.hwnd);
    }
}

/// ウィンドウを閉じる（キャンセルのボタンを押したことにする）。
fn post_close(hwnd: HWND) {
    // SAFETY: hwnd が既に無ければ PostMessageW が失敗するだけ
    unsafe {
        let _ = PostMessageW(
            Some(hwnd),
            TDM_CLICK_BUTTON.0 as u32,
            WPARAM(IDCANCEL.0 as usize),
            LPARAM(0),
        );
    }
}

unsafe extern "system" fn callback<T: Send + 'static>(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    _lparam: LPARAM,
    data: isize,
) -> HRESULT {
    // SAFETY: data は confirm が渡した State で、TaskDialogIndirect が戻るまで生きている
    let state = unsafe { &*(data as *const Mutex<State<T>>) };
    match TASKDIALOG_NOTIFICATIONS(msg as i32) {
        TDN_CREATED => {
            lock(state).created = Some(Instant::now());
            bring_to_front(hwnd);
            S_OK
        }
        TDN_BUTTON_CLICKED => {
            let mut s = lock(state);
            if s.worker.is_some() {
                // 本人確認のあいだは閉じない（Windows Hello の親を消さない）。終わったら閉じる
                return if s.finished.load(Ordering::Acquire) {
                    S_OK
                } else {
                    S_FALSE
                };
            }
            let id = wparam.0 as i32;
            if id != ID_APPROVE && id != ID_TIMED {
                if s.denied.is_none() {
                    s.denied = Some("canceled");
                }
                return S_OK;
            }
            // 時間切れのあとに処理されたクリックでは、本人確認を始めない
            let expired = s.created.is_some_and(|t| t.elapsed() >= TIMEOUT);
            if s.denied.is_some() || expired {
                s.denied.get_or_insert("timeout");
                return S_OK;
            }
            let Some(verify) = s.verify.take() else {
                return S_OK;
            };
            let timed = id == ID_TIMED;
            show_verifying(hwnd, &s.verifying);
            // 最前面の指定は外す（親を指定できない Windows Hello が、このウィンドウの下に隠れないように）。
            // ウィンドウは閉じずに残す
            // SAFETY: hwnd は確認のウィンドウ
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
            let finished = Arc::clone(&s.finished);
            let raw = hwnd.0 as isize;
            let spawned = thread::Builder::new()
                .name("serk-confirm-verify".into())
                .spawn(move || {
                    let hwnd = HWND(raw as *mut core::ffi::c_void);
                    // 本人確認の関数がパニックしても、終わった印を立ててウィンドウを閉じる
                    // （閉じないと承認の順番待ちが止まる）。パニックは join で Err になる
                    let _done = Finished {
                        flag: finished,
                        hwnd,
                    };
                    verify(hwnd, timed)
                });
            match spawned {
                Ok(worker) => {
                    s.worker = Some(worker);
                    S_FALSE
                }
                Err(_) => {
                    // 利用者の拒否ではないので、呼び出し側が内部エラーにする
                    s.denied = Some("worker_failed");
                    S_OK
                }
            }
        }
        TDN_TIMER => {
            let mut s = lock(state);
            if s.worker.is_some() {
                // 閉じる知らせを取りこぼしたときの備え
                if s.finished.load(Ordering::Acquire) {
                    post_close(hwnd);
                }
            } else if wparam.0 as u128 >= TIMEOUT.as_millis() && s.denied.is_none() {
                s.denied = Some("timeout");
                drop(s);
                post_close(hwnd);
            }
            S_OK
        }
        TDN_DESTROYED => S_OK,
        _ => S_OK,
    }
}
