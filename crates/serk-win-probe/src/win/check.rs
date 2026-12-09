//! 利用者の側の確かめ（項目 1〜4、7、8）と、片付けのあとの確かめ。

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::io::{Read as _, Write as _};
use std::os::windows::io::FromRawHandle;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use windows::Security::Credentials::KeyCredentialStatus;
use windows::Win32::Foundation::{
    GENERIC_READ, GENERIC_WRITE, HLOCAL, HWND, INVALID_HANDLE_VALUE, LPARAM, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAGS_AND_ATTRIBUTES, FILE_GENERIC_READ, FILE_SHARE_NONE, FILE_WRITE_DATA,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows::Win32::System::Services::SERVICE_RUNNING;
use windows::Win32::System::Threading::{
    GetCurrentProcessId, OpenProcess, PROCESS_ACCESS_RIGHTS, PROCESS_CREATE_THREAD,
    PROCESS_DUP_HANDLE, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_OPERATION, PROCESS_VM_READ,
    PROCESS_VM_WRITE,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsWindowVisible, MB_ICONQUESTION,
    MB_YESNO, MessageBoxW,
};
use windows::core::{BOOL, HSTRING, PWSTR};

use super::svc::{self, MSG_TEXT, MSG_TITLE};
use super::util::{
    ERROR_ACCESS_DENIED, INSTALL_DIR_LABEL, OwnedHandle, SidBuf, current_user_sid, is_win32,
    lookup_account_sid, process_image_name, program_data_dir, session_of, win_err,
};
use super::{KEY_NAME, PIPE_NAME, SERVICE_ACCOUNT};
use crate::report::{Report, Verdict};

const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PIPE_BUSY: u32 = 231;

/// 項目 1〜4、7、8 を確かめる。
pub fn check(r: &mut Report) {
    // サービスの状態
    let (status, account) = match svc::query_service_for_user() {
        Ok(v) => v,
        Err(e) => {
            return r.add(
                Verdict::Error,
                "準備",
                format!("サービスを読めません（先に install を流してください）: {e}"),
            );
        }
    };
    if status.dwCurrentState != SERVICE_RUNNING {
        return r.add(
            Verdict::Error,
            "準備",
            format!(
                "サービスが動いていません（状態 {}、終了コード {}）",
                svc::state_name(status.dwCurrentState),
                status.dwWin32ExitCode
            ),
        );
    }
    let pid = status.dwProcessId;
    r.add(
        Verdict::Info,
        "準備",
        format!("サービスの PID {pid}、アカウント {account}"),
    );
    let expected = match lookup_account_sid(SERVICE_ACCOUNT) {
        Ok(s) => s,
        Err(e) => {
            return r.add(
                Verdict::Error,
                "準備",
                format!("{SERVICE_ACCOUNT} の SID を引けません: {e}"),
            );
        }
    };
    let me = match current_user_sid() {
        Ok(s) => s,
        Err(e) => return r.add(Verdict::Error, "準備", e),
    };
    r.add(
        Verdict::Info,
        "準備",
        format!(
            "LookupAccountNameW({SERVICE_ACCOUNT}) = {}",
            expected.to_sddl()
        ),
    );

    // 項目 1 は、サービスの中で確かめた結果をパイプで受け取るので、項目 3・4 のあとに書く
    check_process_access(r, pid);
    let info = check_pipe(r, &expected, &me);
    report_service_info(r, info.as_ref(), &me);
    r.add(
        Verdict::Skip,
        "7",
        "標準ユーザーの端末での SID と公開鍵の結び付き：この端末では確かめない（管理者が別のアカウントの端末が要る）",
    );
    check_message(r);
}

/// 項目 2：サービスのプロセスを、利用者が開けないこと。
fn check_process_access(r: &mut Report, pid: u32) {
    let rights: [(PROCESS_ACCESS_RIGHTS, &str); 4] = [
        (PROCESS_VM_READ, "PROCESS_VM_READ"),
        (
            PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
            "PROCESS_VM_WRITE | PROCESS_VM_OPERATION",
        ),
        (PROCESS_DUP_HANDLE, "PROCESS_DUP_HANDLE"),
        (PROCESS_CREATE_THREAD, "PROCESS_CREATE_THREAD"),
    ];
    for (i, (right, name)) in rights.iter().enumerate() {
        let id = format!("2-{}", i + 1);
        // SAFETY: 開けたハンドルは OwnedHandle がすぐ閉じる
        match unsafe { OpenProcess(*right, false, pid) } {
            Ok(h) => {
                drop(OwnedHandle(h));
                r.add(
                    Verdict::Ng,
                    &id,
                    format!("利用者がサービスのプロセスを {name} で開けた"),
                );
            }
            Err(e) if is_win32(&e, ERROR_ACCESS_DENIED) => r.add(
                Verdict::Ok,
                &id,
                format!("利用者はサービスのプロセスを {name} で開けない（アクセス拒否）"),
            ),
            Err(e) => r.add(Verdict::Error, &id, win_err("OpenProcess", &e)),
        }
    }
    // 参考：情報の読み取りだけの権限
    // SAFETY: 開けたハンドルは OwnedHandle がすぐ閉じる
    let limited = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => {
            drop(OwnedHandle(h));
            "開ける".to_string()
        }
        Err(e) => win_err("開けない", &e),
    };
    r.add(
        Verdict::Info,
        "2-5",
        format!("参考：PROCESS_QUERY_LIMITED_INFORMATION では {limited}"),
    );
}

/// パイプを、指定したアクセス権と識別レベルで開く。パイプが無ければ少し待つ。
fn open_pipe(access: u32) -> Result<OwnedHandle, windows::core::Error> {
    let name = HSTRING::from(PIPE_NAME);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        // SAFETY: name は呼び出しのあいだ生きている
        let r = unsafe {
            CreateFileW(
                &name,
                access,
                FILE_SHARE_NONE,
                None,
                OPEN_EXISTING,
                FILE_FLAGS_AND_ATTRIBUTES(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0),
                None,
            )
        };
        match r {
            Ok(h) => return Ok(OwnedHandle(h)),
            Err(e)
                if (is_win32(&e, ERROR_PIPE_BUSY) || is_win32(&e, ERROR_FILE_NOT_FOUND))
                    && Instant::now() < deadline =>
            {
                // SAFETY: name は呼び出しのあいだ生きている
                unsafe {
                    let _ = WaitNamedPipeW(&name, 1000);
                }
                std::thread::sleep(Duration::from_millis(200));
            }
            Err(e) => return Err(e),
        }
    }
}

/// パイプの所有者（SID の文字列）と、所有者と DACL の SDDL。所有者が `expected` と同じかも返す。
fn pipe_owner(h: &OwnedHandle, expected: &SidBuf) -> Result<(bool, String, String), String> {
    // SAFETY: 返された記述子と文字列は LocalFree で解放する。owner は記述子の中を指す
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let rc = GetSecurityInfo(
            h.0,
            SE_KERNEL_OBJECT,
            info,
            Some(&mut owner),
            None,
            None,
            None,
            Some(&mut sd),
        );
        if rc.is_err() {
            return Err(format!("GetSecurityInfo: win32 error {}", rc.0));
        }
        let same = expected.equals(owner);
        let owner_text = super::util::sid_to_string(owner);
        let mut s = PWSTR::null();
        let sddl = match ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            info,
            &mut s,
            None,
        ) {
            Ok(()) => {
                let t = s.to_string().unwrap_or_default();
                let _ = LocalFree(Some(HLOCAL(s.0 as *mut c_void)));
                t
            }
            Err(e) => win_err("ConvertSecurityDescriptorToStringSecurityDescriptorW", &e),
        };
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok((same, owner_text, sddl))
    }
}

/// 1 行の要求を送り、サービスが閉じるまで応答を読む。
fn request(h: OwnedHandle, req: &str) -> Result<String, String> {
    // SAFETY: h の所有権を File に移す（File が閉じる）
    let mut f = unsafe { std::fs::File::from_raw_handle(h.0.0) };
    std::mem::forget(h);
    f.write_all(format!("{req}\n").as_bytes())
        .map_err(|e| format!("書き込み: {e}"))?;
    // サービスは応答を書き、読み終わるのを待って（FlushFileBuffers）からパイプを切る。
    // 切られたあとの読み取りは ERROR_BROKEN_PIPE（109）か ERROR_PIPE_NOT_CONNECTED（233）で終わる
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n]),
            Err(e) if matches!(e.raw_os_error(), Some(109 | 233)) => break,
            Err(e) => return Err(format!("読み取り: {e}")),
        }
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

fn parse_info(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| l.split_once(": "))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

/// 項目 3・4：パイプの所有者、個別のアクセス権で開いたパイプでの送受信。
fn check_pipe(r: &mut Report, expected: &SidBuf, me: &SidBuf) -> Option<BTreeMap<String, String>> {
    let access = FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0;
    let h = match open_pipe(access) {
        Ok(h) => h,
        Err(e) => {
            r.add(
                Verdict::Ng,
                "4-1",
                format!(
                    "FILE_GENERIC_READ | FILE_WRITE_DATA（0x{access:x}）だけでパイプを開けない: {}",
                    win_err("CreateFileW", &e)
                ),
            );
            return None;
        }
    };
    r.add(
        Verdict::Ok,
        "4-1",
        format!("FILE_GENERIC_READ | FILE_WRITE_DATA（0x{access:x}）だけでパイプを開けた"),
    );
    // 所有者がサービスの SID だと照合できたときだけ、要求を送る（ADR 0011 の、何も送る前に所有者を
    // 照合する設計と同じ）。照合できなければ、応答に頼る項目は確かめない
    let mut owner_ok = false;
    match pipe_owner(&h, expected) {
        Ok((same, owner, sddl)) => {
            owner_ok = same;
            r.add(
                if same { Verdict::Ok } else { Verdict::Ng },
                "3-1",
                format!(
                    "パイプの所有者は {owner}（{}）",
                    if same {
                        "サービスの SID と一致"
                    } else {
                        "サービスの SID と違う"
                    }
                ),
            );
            r.add(
                Verdict::Ok,
                "4-2",
                "そのハンドルで所有者を取れた（GetSecurityInfo）",
            );
            r.add(Verdict::Info, "3-2", format!("パイプの SDDL：{sddl}"));
        }
        Err(e) => {
            r.add(
                Verdict::Ng,
                "4-2",
                format!("そのハンドルで所有者を取れない: {e}"),
            );
            r.add(
                Verdict::Unverified,
                "3-1",
                "所有者を取れないので、パイプの所有者を確かめていない",
            );
        }
    }
    let info = if !owner_ok {
        drop(h);
        r.add(
            Verdict::Unverified,
            "4-3",
            "パイプの所有者をサービスの SID と照合できないので、要求を送らずに閉じた",
        );
        r.add(
            Verdict::Unverified,
            "4-4",
            "要求を送っていないので、サービスから見た接続元を確かめていない",
        );
        None
    } else {
        match request(h, "info") {
            Ok(text) if text.contains("service_token_user:") => {
                r.add(Verdict::Ok, "4-3", "そのハンドルで要求を送り、応答を読めた");
                Some(parse_info(&text))
            }
            Ok(text) => {
                r.add(
                    Verdict::Ng,
                    "4-3",
                    format!("応答が想定と違う: {}", text.trim()),
                );
                None
            }
            Err(e) => {
                r.add(Verdict::Ng, "4-3", format!("送受信できない: {e}"));
                None
            }
        }
    };
    if let Some(client) = info.as_ref().and_then(|m| m.get("client_sid")) {
        let mine = me.to_sddl();
        r.add(
            if *client == mine {
                Verdict::Ok
            } else {
                Verdict::Ng
            },
            "4-4",
            format!(
                "サービスが ImpersonateNamedPipeClient で読んだ接続元の SID は {client}（自分の SID と{}）",
                if *client == mine { "一致" } else { "違う" }
            ),
        );
    }

    // ADR 0011 の 4：GENERIC_WRITE（FILE_CREATE_PIPE_INSTANCE を含む）では開けないこと
    match open_pipe(GENERIC_READ.0 | GENERIC_WRITE.0) {
        Ok(h) => {
            drop(h);
            r.add(
                Verdict::Ng,
                "4-5",
                "GENERIC_READ | GENERIC_WRITE でも開けた（ADR 0011 は、この DACL ではアクセス拒否になるとしている）",
            );
        }
        Err(e) if is_win32(&e, ERROR_ACCESS_DENIED) => r.add(
            Verdict::Ok,
            "4-5",
            "GENERIC_READ | GENERIC_WRITE では開けない（アクセス拒否）",
        ),
        Err(e) => r.add(Verdict::Error, "4-5", win_err("CreateFileW", &e)),
    }

    // 利用者が同じ名前のインスタンスを足せないこと（G3）
    // SAFETY: 作れたハンドルはすぐ閉じる
    let squat = unsafe {
        CreateNamedPipeW(
            &HSTRING::from(PIPE_NAME),
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            4096,
            4096,
            0,
            None,
        )
    };
    if squat == INVALID_HANDLE_VALUE {
        let e = windows::core::Error::from_thread();
        if is_win32(&e, ERROR_ACCESS_DENIED) {
            r.add(
                Verdict::Ok,
                "3-3",
                "利用者は同じ名前のパイプのインスタンスを作れない（アクセス拒否）",
            );
        } else if is_win32(&e, ERROR_PIPE_BUSY) {
            r.add(
                Verdict::Unverified,
                "3-3",
                "インスタンスの数の上限で断られた（DACL で断られたかは分からない）",
            );
        } else {
            r.add(Verdict::Error, "3-3", win_err("CreateNamedPipeW", &e));
        }
    } else {
        drop(OwnedHandle(squat));
        r.add(
            Verdict::Ng,
            "3-3",
            "利用者が同じ名前のパイプのインスタンスを作れた",
        );
    }
    info
}

/// 項目 1 と、サービスの中で確かめた参考の値。
fn report_service_info(r: &mut Report, info: Option<&BTreeMap<String, String>>, me: &SidBuf) {
    let Some(info) = info else {
        r.add(
            Verdict::Unverified,
            "1",
            "照合できたサービスの応答が無いので、DPAPI の結果を確かめていない",
        );
        return r.add(
            Verdict::Unverified,
            "3-4",
            "照合できたサービスの応答が無いので、サービスのトークンのユーザーを確かめていない",
        );
    };
    let get = |k: &str| info.get(k).map(String::as_str).unwrap_or("(なし)");
    let dpapi = get("dpapi");
    r.add(
        if dpapi.starts_with("ok") {
            Verdict::Ok
        } else {
            Verdict::Ng
        },
        "1",
        format!("仮想アカウントのサービスで CryptProtectData → CryptUnprotectData: {dpapi}"),
    );
    r.add(
        Verdict::Info,
        "1-1",
        format!("サービスのプロファイル: {}", get("service_profile")),
    );
    let is_service = get("service_token_user_is_service_sid");
    r.add(
        if is_service == "yes" {
            Verdict::Ok
        } else {
            Verdict::Ng
        },
        "3-4",
        format!(
            "サービスのトークンのユーザー {}（サービスの SID と一致: {is_service}）",
            get("service_token_user")
        ),
    );
    let mine = me.to_sddl();
    if get("service_token_user") == mine {
        r.add(
            Verdict::Ng,
            "3-5",
            "サービスが利用者と同じユーザーで動いている",
        );
    }
    r.add(
        Verdict::Info,
        "参考",
        format!(
            "サービスのセッション {}、接続元のセッション {}",
            get("service_session"),
            get("client_session")
        ),
    );
    r.add(
        Verdict::Info,
        "参考",
        format!(
            "サービスの中から KeyCredentialManager：IsSupportedAsync = {}、OpenAsync({KEY_NAME}) = {}",
            get("service_keycredential_supported"),
            get("service_keycredential_open")
        ),
    );
}

/// 画面のタイトルが `MSG_TITLE` の、見えているトップレベルのウィンドウを集める。
fn find_message_windows() -> Vec<(isize, u32)> {
    unsafe extern "system" fn cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        // SAFETY: lparam は find_message_windows の Vec を指す
        unsafe {
            let found = &mut *(lparam.0 as *mut Vec<(isize, u32)>);
            if IsWindowVisible(hwnd).as_bool() {
                let mut buf = [0u16; 128];
                let n = GetWindowTextW(hwnd, &mut buf);
                if n > 0 && String::from_utf16_lossy(&buf[..n as usize]) == MSG_TITLE {
                    let mut pid = 0u32;
                    GetWindowThreadProcessId(hwnd, Some(&mut pid));
                    found.push((hwnd.0 as isize, pid));
                }
            }
        }
        true.into()
    }
    let mut found: Vec<(isize, u32)> = Vec::new();
    // SAFETY: found は EnumWindows が戻るまで生きている
    unsafe {
        let _ = EnumWindows(Some(cb), LPARAM(&mut found as *mut _ as isize));
    }
    found
}

/// 項目 8：サービスが利用者のセッションに出した画面と、利用者のプロセスが出した同じ文面の画面。
///
/// 始める前から同じタイトルの画面があれば数えない。この回に新しく出た画面のうち、持ち主がこの道具の
/// プロセスのものを偽の画面、それ以外でただ 1 つのものをサービスの画面とする。サービスの画面を
/// 見分けられなかったときと、ボタンが押される前に時間切れになったときは、未確認とする。
fn check_message(r: &mut Report) {
    // SAFETY: 引数なし
    let my_pid = unsafe { GetCurrentProcessId() };
    let before: std::collections::BTreeSet<isize> =
        find_message_windows().into_iter().map(|(h, _)| h).collect();
    if !before.is_empty() {
        r.add(
            Verdict::Info,
            "8-0",
            format!(
                "始める前から同じタイトルの画面が {} 個あった（数えない）",
                before.len()
            ),
        );
    }
    // 利用者のプロセスが出す、同じタイトルと文面の画面（偽の画面のつもり）
    let (spoof_tx, spoof_rx) = mpsc::channel();
    std::thread::spawn(move || {
        // SAFETY: 文字列は呼び出しのあいだ生きている
        let res = unsafe {
            MessageBoxW(
                None,
                &HSTRING::from(MSG_TEXT),
                &HSTRING::from(MSG_TITLE),
                MB_YESNO | MB_ICONQUESTION,
            )
        };
        let _ = spoof_tx.send(res.0);
    });
    // サービスに画面を出させる（ボタンが押されるまで応答が返らないので、別のスレッドで待つ）
    let (svc_tx, svc_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let res = open_pipe(FILE_GENERIC_READ.0 | FILE_WRITE_DATA.0)
            .map_err(|e| win_err("CreateFileW", &e))
            .and_then(|h| {
                // 開き直した接続でも、送る前に所有者をサービスの SID と照合する
                let expected = lookup_account_sid(SERVICE_ACCOUNT)?;
                match pipe_owner(&h, &expected) {
                    Ok((true, _, _)) => request(h, "msg"),
                    Ok((false, owner, _)) => Err(format!(
                        "パイプの所有者 {owner} がサービスの SID と違うので、要求を送らずに閉じた"
                    )),
                    Err(e) => Err(format!(
                        "パイプの所有者を取れないので、要求を送らずに閉じた: {e}"
                    )),
                }
            });
        let _ = svc_tx.send(res);
    });

    // サービスの応答と偽の画面の応答が両方返るまで（ボタンが押されるか時間切れまで）、新しく出た
    // 画面を集め続ける。サービスが先にエラーを返しても、偽の画面が出る前に打ち切らない
    let deadline = Instant::now() + Duration::from_secs(u64::from(svc::MSG_TIMEOUT_SECS) + 30);
    let mut seen: BTreeMap<isize, u32> = BTreeMap::new();
    let mut svc_result: Option<Result<String, String>> = None;
    let mut svc_gone = false;
    let mut spoof_result: Option<i32> = None;
    loop {
        for (hwnd, pid) in find_message_windows() {
            if !before.contains(&hwnd) {
                seen.entry(hwnd).or_insert(pid);
            }
        }
        if spoof_result.is_none() {
            spoof_result = spoof_rx.try_recv().ok();
        }
        if svc_result.is_none() && !svc_gone {
            match svc_rx.try_recv() {
                Ok(res) => svc_result = Some(res),
                Err(mpsc::TryRecvError::Disconnected) => svc_gone = true,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let svc_done = svc_result.is_some() || svc_gone;
        if (svc_done && spoof_result.is_some()) || Instant::now() > deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }

    let others: Vec<u32> = seen.values().copied().filter(|p| *p != my_pid).collect();
    let spoof_seen = seen.values().any(|p| *p == my_pid);
    for pid in seen.values() {
        let who = if *pid == my_pid {
            "この道具のプロセスが出した偽の画面"
        } else {
            "この回に出た、この道具以外のプロセスの画面"
        };
        let name = process_image_name(*pid).unwrap_or_else(|e| format!("名前を読めない（{e}）"));
        let session = session_of(*pid)
            .map(|s| s.to_string())
            .unwrap_or_else(|e| e);
        r.add(
            Verdict::Info,
            "8-1",
            format!("{who}：持ち主の PID {pid}、実行ファイル {name}、セッション {session}"),
        );
    }
    let service_window_identified = others.len() == 1;
    match others.len() {
        1 => {}
        0 => r.add(
            Verdict::Unverified,
            "8-1",
            "サービスの要求で出た画面を見つけられなかった",
        ),
        n => r.add(
            Verdict::Unverified,
            "8-1",
            format!("この道具以外の画面が {n} 個出て、どれがサービスの画面か見分けられない"),
        ),
    }
    if !spoof_seen {
        r.add(
            Verdict::Unverified,
            "8-1",
            "偽の画面を見つけられなかった（見比べられていない）",
        );
    }

    match svc_result {
        Some(Ok(text)) => {
            let line = text
                .lines()
                .find_map(|l| l.strip_prefix("msg_result: "))
                .unwrap_or("(応答なし)")
                .to_string();
            // 6 = はい、7 = いいえ。ボタンが押されたときだけ、画面が利用者に届いたとみなす
            let pressed = line.starts_with("ok response=6") || line.starts_with("ok response=7");
            let verdict = if pressed && service_window_identified {
                Verdict::Ok
            } else if line.starts_with("error") {
                Verdict::Ng
            } else {
                Verdict::Unverified
            };
            r.add(
                verdict,
                "8-2",
                format!(
                    "サービスから WTSSendMessageW で利用者のセッションに画面を出す: {line}（6 = はい、7 = いいえ、32000 = 時間切れ。OK は、ボタンが押され、かつ画面を見分けられたときだけ）"
                ),
            );
        }
        Some(Err(e)) => r.add(Verdict::Unverified, "8-2", e),
        None => r.add(
            Verdict::Unverified,
            "8-2",
            "サービスの応答が返らない（画面を出せたか分からない）",
        ),
    }
    match spoof_result {
        Some(v) => r.add(
            Verdict::Info,
            "8-3",
            format!("偽の画面の応答: {v}（6 = はい）"),
        ),
        None => r.add(Verdict::Info, "8-3", "偽の画面が閉じられていない"),
    }
    r.add(
        Verdict::Manual,
        "8-4",
        "2 つの画面を見比べて、利用者が見分けられる違い（アイコン、タスクバー、前面に出るか、ボタン）があったかを手で書く",
    );
}

/// 片付けのあと、サービス・フォルダ・Windows Hello の鍵が残っていないことを確かめる。
pub fn verify_clean(r: &mut Report) {
    match svc::service_exists() {
        Ok(false) => r.add(Verdict::Ok, "片付け", "サービスは残っていない"),
        Ok(true) => r.add(
            Verdict::Ng,
            "片付け",
            "サービスが残っている（uninstall を流し直す）",
        ),
        Err(e) => r.add(Verdict::Error, "片付け", e),
    }
    match program_data_dir() {
        Ok(d) if d.exists() => r.add(
            Verdict::Ng,
            "片付け",
            format!("{INSTALL_DIR_LABEL} が残っている"),
        ),
        Ok(_) => r.add(
            Verdict::Ok,
            "片付け",
            format!("{INSTALL_DIR_LABEL} は残っていない"),
        ),
        Err(e) => r.add(Verdict::Error, "片付け", e),
    }
    match super::hello::key_status(KEY_NAME) {
        Ok(KeyCredentialStatus::NotFound) => r.add(
            Verdict::Ok,
            "片付け",
            format!("Windows Hello の鍵 {KEY_NAME} は残っていない"),
        ),
        Ok(s) => r.add(
            Verdict::Ng,
            "片付け",
            format!(
                "Windows Hello の鍵 {KEY_NAME} が残っている（OpenAsync = {}）",
                svc::key_status_name(s)
            ),
        ),
        Err(e) => r.add(Verdict::Error, "片付け", e),
    }
    let trial = super::hello::TRIAL_AGENT_KEY_NAME;
    match super::hello::key_status(trial) {
        Ok(KeyCredentialStatus::NotFound) => r.add(
            Verdict::Ok,
            "片付け",
            format!("#22 の試用の鍵 {trial} は残っていない"),
        ),
        Ok(s) => r.add(
            Verdict::Ng,
            "片付け",
            format!(
                "#22 の試用の鍵 {trial} が残っている（OpenAsync = {}。restore-state を流し直す）",
                svc::key_status_name(s)
            ),
        ),
        Err(e) => r.add(Verdict::Error, "片付け", e),
    }
    match super::state::saved_exists() {
        Ok(false) => r.add(
            Verdict::Ok,
            "片付け",
            "#22 の控えは残っていない（restore-state で戻し終えている）",
        ),
        Ok(true) => r.add(
            Verdict::Ng,
            "片付け",
            "#22 の控えが残っている（restore-state がまだか、戻せなかったものがある）",
        ),
        Err(e) => r.add(Verdict::Error, "片付け", e),
    }
}
