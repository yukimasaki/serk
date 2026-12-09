//! 承認と解錠の前に出す、serk 自身の確認のウィンドウ（TaskDialog）。
//!
//! エージェントは常駐のプロセスなので、Windows は自分から前面に出ることを許さず、親を
//! 非表示のウィンドウにした Windows Hello のダイアログは、ほかのウィンドウの後ろに出ていた。
//! そこで、先にこのウィンドウを最前面に出し、利用者が中のボタンを押した（そのクリックで
//! エージェントが前面のプロセスになった）あとに、このウィンドウを親にして Windows Hello を開く。
//!
//! - 何の承認か（見出し）と、対象・操作・呼び出し元（本文）を出し、許可の範囲を選ばせる
//! - 前面に出られなかったら、タスクバーのボタンを点滅させ、通知を出す（[`super::attention`]）
//! - 出た直後と、キーボードで前面になった直後の短いあいだは、ボタンを受け付けない
//!   （ほかのアプリに打った Enter で拒否や承認にならないように。[`super::attention::INPUT_GUARD`]）
//! - Windows Hello を開いているあいだは閉じずに残す（閉じると親と前面の権利を失う）
//! - [`TIMEOUT`] のあいだ押されなければ、拒否として閉じる
//!
//! TaskDialog は comctl32 v6 の関数なので、実行ファイルにマニフェスト（`serk-win-agent.manifest`）を
//! 埋め込んでいる。表示の中身は OS に依存しない層（[`crate::engine::ConfirmText`]）が作る。
//! 承認ヘルパー（#41）でも同じ部品を使えるよう、[`confirm`] は承認の中身や Windows Hello の
//! 種類を知らない。本人確認は、ウィンドウを受け取る関数として呼び出し側が渡す。

use std::any::Any;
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
    HWND_NOTOPMOST, IDCANCEL, PostMessageW, SWP_NOMOVE, SWP_NOSIZE, SendMessageW, SetWindowPos,
};
use windows::core::{HRESULT, HSTRING, PCWSTR};

use super::attention::Attention;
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
    /// 時間切れの時刻（承認のボタンの時点でも確かめる）。WebView2 の確認の窓から戻したときは、
    /// 最初の窓を出した時刻からの残りを引き継ぐ。
    deadline: Instant,
    /// 本人確認のあいだの見出し（ウィンドウが閉じるまで生かしておく）。
    verifying: HSTRING,
}

/// ウィンドウのコールバックに渡すもの。
struct Shared<T: Send + 'static> {
    state: Mutex<State<T>>,
    /// 前面に出す・通知する・出た直後のボタンを受け付けない（ウィンドウのスレッドだけが触る）。
    attention: Attention,
}

/// 本人確認の関数（型を消したもの）。WebView2 の確認の窓と TaskDialog のあいだで受け渡す。
type Erased = Box<dyn FnOnce(HWND, bool) -> Box<dyn Any + Send> + Send>;

/// 確認のウィンドウを出し、承認のボタンが押されたら `verify` で本人確認する。
///
/// cargo の feature `webview-ui` のときは、WebView2 の確認の窓（[`super::confirm_webview`]）を出す。
/// WebView2 の実行環境が無い・本人確認を始める前に使えなくなったときは、TaskDialog に戻す（時間切れは
/// 数え直さず、残りを引き継ぐ）。feature が無ければ TaskDialog だけを使う。
///
/// 閉じるまで戻らない。本人確認は別のスレッドで走らせ、そのあいだもウィンドウは応答を続ける
/// （親のスレッドが止まると、Windows Hello のダイアログが応答しなくなるため）。
///
/// ウィンドウを出せなかったら `Err`（comctl32 v6 が読めないなど）。
pub fn confirm<T, F>(text: &ConfirmText, verify: F) -> Result<Outcome<T>, String>
where
    T: Send + 'static,
    F: FnOnce(HWND, bool) -> T + Send + 'static,
{
    let deadline = Instant::now() + TIMEOUT;
    let erased: Erased =
        Box::new(move |hwnd, timed| Box::new(verify(hwnd, timed)) as Box<dyn Any + Send>);
    match confirm_erased(text, erased, deadline)? {
        Outcome::Approved { result } => result
            .downcast::<T>()
            .map(|r| Outcome::Approved { result: *r })
            .map_err(|_| "本人確認の結果の型が違います".to_string()),
        Outcome::Denied(reason) => Ok(Outcome::Denied(reason)),
    }
}

/// WebView2 の確認の窓を使うか。`dev-tools` のときだけ、`SERK_CONFIRM_UI=taskdialog` で TaskDialog を選べる
/// （戻す経路の確かめ用。配布物では読まない）。
#[cfg(all(feature = "webview-ui", feature = "dev-tools"))]
fn use_webview() -> bool {
    !std::env::var_os("SERK_CONFIRM_UI").is_some_and(|v| v == "taskdialog")
}

/// WebView2 の確認の窓を使うか（配布物では常に使う）。
#[cfg(all(feature = "webview-ui", not(feature = "dev-tools")))]
fn use_webview() -> bool {
    true
}

/// TaskDialog に戻したログのファイル（`%LOCALAPPDATA%\serk\` の下）と、入れ替える大きさ。
#[cfg(feature = "webview-ui")]
const FALLBACK_LOG: &str = "confirm-fallback.log";
#[cfg(feature = "webview-ui")]
const FALLBACK_LOG_MAX: u64 = 64 * 1024;

/// TaskDialog に戻した理由を、`%LOCALAPPDATA%\serk\confirm-fallback.log` に 1 行足す（UNIX 秒・実行ファイルの
/// 名前・理由）。理由は WebView2 の呼び出しの失敗などで、確認の文面は含まない。64 KiB を超えたら、前の
/// ファイルを `.old` にして書き直す。書けなくても、確認には影響させない。
#[cfg(feature = "webview-ui")]
fn log_fallback(reason: &str) {
    use std::io::Write as _;
    let Some(base) = std::env::var_os("LOCALAPPDATA")
        .map(std::path::PathBuf::from)
        .filter(|p| p.is_absolute())
    else {
        return;
    };
    let dir = base.join("serk");
    if std::fs::create_dir_all(&dir).is_err() {
        return;
    }
    let path = dir.join(FALLBACK_LOG);
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > FALLBACK_LOG_MAX) {
        let _ = std::fs::rename(&path, dir.join(format!("{FALLBACK_LOG}.old")));
    }
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let exe = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let line = format!(
        "{secs} {exe} WebView2 から TaskDialog に戻しました: {}\n",
        reason.replace(['\r', '\n'], " ")
    );
    let _ = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .and_then(|mut f| f.write_all(line.as_bytes()));
}

fn confirm_erased(
    text: &ConfirmText,
    verify: Erased,
    deadline: Instant,
) -> Result<Outcome<Box<dyn Any + Send>>, String> {
    #[cfg(feature = "webview-ui")]
    let verify = if use_webview() {
        use super::confirm_webview::WebOutcome;
        match super::confirm_webview::confirm(text, verify, deadline) {
            WebOutcome::Approved(result) => return Ok(Outcome::Approved { result }),
            WebOutcome::Denied(reason) => return Ok(Outcome::Denied(reason)),
            WebOutcome::Failed(message) => return Err(message),
            WebOutcome::Fallback { verify, reason } => {
                // 承認ヘルパーの標準出力はブリッジとのやりとりに使い、標準エラーはブリッジが捨てるので、
                // 利用者のフォルダのログにも 1 行書く。文面（Vault などの名前）は書かない
                eprintln!(
                    "serk: 承認の画面を WebView2 で出せないので、標準の確認のウィンドウに戻します（{reason}）"
                );
                log_fallback(&reason);
                verify
            }
        }
    } else {
        verify
    };
    taskdialog(text, verify, deadline)
}

/// TaskDialog の確認のウィンドウ。呼んだスレッドでウィンドウのメッセージを回す。
fn taskdialog<T, F>(text: &ConfirmText, verify: F, deadline: Instant) -> Result<Outcome<T>, String>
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

    let shared = Shared {
        state: Mutex::new(State::<T> {
            verify: Some(Box::new(verify)),
            worker: None,
            finished: Arc::new(AtomicBool::new(false)),
            denied: None,
            deadline,
            verifying: HSTRING::from(VERIFYING),
        }),
        attention: Attention::default(),
    };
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
        lpCallbackData: &shared as *const Shared<T> as isize,
        ..Default::default()
    };
    // SAFETY: config が指す文字列・ボタン・状態は、TaskDialogIndirect が戻るまでこの関数の中で
    // 生きている。コールバックは同じスレッドで、戻るまでのあいだにだけ呼ばれる。ウィンドウは
    // 戻る前に破棄されるので、attention もウィンドウより長く生きる
    let shown = unsafe { TaskDialogIndirect(&config, None, None, None) };

    let mut s = lock(&shared.state);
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
    // SAFETY: data は confirm が渡した Shared で、TaskDialogIndirect が戻るまで生きている
    let shared = unsafe { &*(data as *const Shared<T>) };
    let state = &shared.state;
    match TASKDIALOG_NOTIFICATIONS(msg as i32) {
        TDN_CREATED => {
            shared.attention.attach(hwnd);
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
            // 出た直後・キーボードで前面になった直後は、押されても閉じない（ほかのアプリに打った
            // キーかもしれない）。時間切れで閉じるときは denied が先に入っている
            if s.denied.is_none() && shared.attention.input_guarded() {
                return S_FALSE;
            }
            let id = wparam.0 as i32;
            if id != ID_APPROVE && id != ID_TIMED {
                if s.denied.is_none() {
                    s.denied = Some("canceled");
                }
                return S_OK;
            }
            // 時間切れのあとに処理されたクリックでは、本人確認を始めない
            let expired = Instant::now() >= s.deadline;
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
            } else if Instant::now() >= s.deadline && s.denied.is_none() {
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
