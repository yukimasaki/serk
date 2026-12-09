//! Named Pipe のサーバー側（エージェント）とクライアント側（ブリッジ）。

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{
    ERROR_NO_DATA, ERROR_PIPE_CONNECTED, HANDLE, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_KERNEL_OBJECT,
};
use windows::Win32::Security::{
    DACL_SECURITY_INFORMATION, EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    RevertToSelf, SECURITY_ATTRIBUTES, TOKEN_QUERY,
};
use windows::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_TYPE_PIPE, GetFileType, PIPE_ACCESS_DUPLEX,
    SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeInfo, ImpersonateNamedPipeClient, NAMED_PIPE_MODE, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_SERVER_END, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
    PIPE_WAIT, WaitNamedPipeW,
};
use windows::Win32::System::Threading::{GetCurrentThread, OpenThreadToken};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::pipe::{HoldOps, MAX_HOLD_TRIES, SelfConnect, Taken, hold_with};

use super::sys::{
    OwnedHandle, SecurityDescriptor, SidBuf, TokenUserBuf, current_user, token_session_id,
    token_user, win_err,
};

/// パイプの送受信バッファの大きさ。バイト単位のパイプなので、これより長い行も、相手が読み進めるあいだに
/// 分けて流れる（1 行の上限 `MAX_LINE_BYTES` に合わせて大きくしない）。
const PIPE_BUFFER: u32 = 64 * 1024;

/// Named Pipe の 1 インスタンスを作り、クライアントの接続を待つ。
/// 接続したパイプと、パイプの相手の PID を返す。
///
/// `first` が真なら `FILE_FLAG_FIRST_PIPE_INSTANCE` を付け、同名のパイプが既にあれば失敗させる
/// （別プロセスが先に同名のパイプを作って待ち受ける「パイプの乗っ取り」に気づくため）。
pub fn accept(name: &str, sd: &SecurityDescriptor, first: bool) -> Result<(File, u32), String> {
    let h = create_instance(name, sd, first)?;
    wait_client(h, name, sd)
}

/// パイプのインスタンスを 1 つ作る（接続はまだ待たない）。`first` は [`accept`] と同じ。
pub fn create_instance(
    name: &str,
    sd: &SecurityDescriptor,
    first: bool,
) -> Result<OwnedHandle, String> {
    let wide = HSTRING::from(name);
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0.0,
        bInheritHandle: false.into(),
    };
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    // SAFETY: wide と sa は呼び出しのあいだ生きている
    let h = unsafe {
        CreateNamedPipeW(
            PCWSTR(wide.as_ptr()),
            open_mode,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER,
            PIPE_BUFFER,
            0,
            Some(&sa),
        )
    };
    if h == INVALID_HANDLE_VALUE {
        Err(win_err(
            "CreateNamedPipeW",
            &windows::core::Error::from_thread(),
        ))
    } else {
        Ok(OwnedHandle(h))
    }
}

/// [`create_instance`] で作ったインスタンスで、クライアントの接続を待つ。
pub fn wait_client(
    mut h: OwnedHandle,
    name: &str,
    sd: &SecurityDescriptor,
) -> Result<(File, u32), String> {
    loop {
        // SAFETY: h は作ったばかりのパイプのハンドル
        match unsafe { ConnectNamedPipe(h.0, None) } {
            Ok(()) => break,
            // CreateNamedPipe と ConnectNamedPipe のあいだに繋がれた場合は成功
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => break,
            // 繋いですぐ切られた場合は、このインスタンスだけを捨てて次を待つ。
            // 先に代わりのインスタンスを作ってから閉じ、パイプ名が一瞬でも消えないようにする
            // （消えると、別プロセスが同名のパイプを先に作れてしまう）
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => {
                let next = create_instance(name, sd, false)?;
                h = next;
            }
            Err(e) => return Err(win_err("ConnectNamedPipe", &e)),
        }
    }
    Ok(into_conn(h))
}

/// パイプの名前を押さえておく 1 組（サーバーのインスタンスと、自分でつないだクライアント）。
///
/// 持っているあいだは、待ち受けのインスタンスが無い瞬間にも名前が空かない。自分でつないであるので、
/// ほかのクライアントがこのインスタンスにつながることも無い。
pub struct NameHolder {
    _server: OwnedHandle,
    _client: File,
}

/// 接続済みのインスタンスを、読み書きする `File` と相手の PID にする。
fn into_conn(h: OwnedHandle) -> (File, u32) {
    let mut client_pid = 0u32;
    // SAFETY: h は接続済みのパイプ。File に所有権を移したら OwnedHandle では閉じない
    unsafe {
        let _ = GetNamedPipeClientProcessId(h.0, &mut client_pid);
        let raw = h.0.0;
        std::mem::forget(h);
        (File::from_raw_handle(raw as RawHandle), client_pid)
    }
}

struct WinHold<'a> {
    name: &'a str,
    sd: &'a SecurityDescriptor,
}

impl HoldOps for WinHold<'_> {
    type Inst = OwnedHandle;
    type Held = NameHolder;
    type Conn = (File, u32);

    fn create(&mut self, first: bool) -> Result<OwnedHandle, String> {
        create_instance(self.name, self.sd, first)
    }

    fn self_connect(
        &mut self,
        inst: OwnedHandle,
    ) -> Result<SelfConnect<OwnedHandle, NameHolder>, String> {
        const ERROR_PIPE_BUSY: i32 = 231;
        // 待ち受けているインスタンスはこれだけなので、つながればこのインスタンスにつながる
        match OpenOptions::new().read(true).open(self.name) {
            Ok(client) => {
                // SAFETY: inst は作ったパイプのハンドル
                match unsafe { ConnectNamedPipe(inst.0, None) } {
                    Ok(()) => {}
                    Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {}
                    Err(e) => return Err(win_err("ConnectNamedPipe", &e)),
                }
                Ok(SelfConnect::Held(NameHolder {
                    _server: inst,
                    _client: client,
                }))
            }
            // ほかのクライアントが先につながった
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => Ok(SelfConnect::Busy(inst)),
            Err(e) => Err(format!("open pipe: {e}")),
        }
    }

    fn take_client(
        &mut self,
        inst: OwnedHandle,
    ) -> Result<Taken<OwnedHandle, (File, u32)>, String> {
        // SAFETY: inst はクライアントがつながったパイプのハンドル（待たずに戻る）
        match unsafe { ConnectNamedPipe(inst.0, None) } {
            Ok(()) => Ok(Taken::Conn(into_conn(inst))),
            Err(e) if e.code() == ERROR_PIPE_CONNECTED.to_hresult() => {
                Ok(Taken::Conn(into_conn(inst)))
            }
            // つないですぐ切られていた。切り離して待ち受けに戻す
            Err(e) if e.code() == ERROR_NO_DATA.to_hresult() => {
                // SAFETY: inst は作ったパイプのハンドル
                unsafe { DisconnectNamedPipe(inst.0) }
                    .map_err(|e| win_err("DisconnectNamedPipe", &e))?;
                Ok(Taken::Gone(inst))
            }
            Err(e) => Err(win_err("ConnectNamedPipe", &e)),
        }
    }
}

/// パイプの最初のインスタンスを `FILE_FLAG_FIRST_PIPE_INSTANCE` で作り、自分でつないで押さえる
/// （[`hold_with`]）。同じ名前のパイプが既にあれば失敗する（パイプの乗っ取りに気づくため）。
///
/// 押さえるまでに先につながったクライアントの接続（と相手の PID）も返す。呼び出し側が処理する。
pub fn hold_name(
    name: &str,
    sd: &SecurityDescriptor,
) -> Result<(NameHolder, Vec<(File, u32)>), String> {
    hold_with(&mut WinHold { name, sd }, MAX_HOLD_TRIES)
}

/// パイプの相手のトークンのユーザーが、`me` と同じかを確かめる（エージェント側）。
///
/// クライアントを識別レベルで偽装（`ImpersonateNamedPipeClient`）してスレッドのトークンを読み、
/// すぐに元に戻す。偽装はパイプから 1 度読んだあとでないと失敗するので、最初の行を読んでから呼ぶ。
pub fn client_is_user(pipe: &File, me: &TokenUserBuf) -> Result<bool, String> {
    let handle = HANDLE(pipe.as_raw_handle());
    // SAFETY: 偽装したら、結果にかかわらず必ず RevertToSelf する。戻せなければプロセスを止める
    // （偽装したまま処理を続けないため）
    let client = unsafe {
        ImpersonateNamedPipeClient(handle)
            .map_err(|e| win_err("ImpersonateNamedPipeClient", &e))?;
        let mut token = HANDLE::default();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
        if RevertToSelf().is_err() {
            std::process::abort();
        }
        opened.map_err(|e| win_err("OpenThreadToken", &e))?;
        let token = OwnedHandle(token);
        token_user(token.0)?
    };
    Ok(client.same_user(me))
}

/// パイプの相手（クライアント）のトークンの、ユーザーの SID とセッション ID を読む（サービスモード）。
///
/// [`client_is_user`] と同じく、識別レベルで偽装してスレッドのトークンを読み、すぐに戻す。
/// セッションは相手のプロセスからではなくトークンから読む（サービスは利用者のプロセスを開けないため）。
pub fn client_identity(pipe: &File) -> Result<(String, u32), String> {
    let handle = HANDLE(pipe.as_raw_handle());
    // SAFETY: 偽装したら、結果にかかわらず必ず RevertToSelf する。戻せなければプロセスを止める
    unsafe {
        ImpersonateNamedPipeClient(handle)
            .map_err(|e| win_err("ImpersonateNamedPipeClient", &e))?;
        let mut token = HANDLE::default();
        let opened = OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, true, &mut token);
        if RevertToSelf().is_err() {
            std::process::abort();
        }
        opened.map_err(|e| win_err("OpenThreadToken", &e))?;
        let token = OwnedHandle(token);
        let sid = token_user(token.0)?.sid_string()?;
        let session = token_session_id(token.0)?;
        Ok((sid, session))
    }
}

/// 開いたパイプの所有者が `service`（`NT SERVICE\serk-agent` の SID）かを確かめる
/// （ブリッジ側。ADR 0011 の 2）。
pub fn owner_is_service(pipe: &File, service: &SidBuf) -> Result<bool, String> {
    // SAFETY: 返された記述子は LocalFree で解放する。owner はその記述子の中を指す
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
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
        let same = !owner.0.is_null() && service.equals(owner);
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        Ok(same)
    }
}

/// 開いたハンドルが Named Pipe のクライアント側か（普通のファイルや、サーバー側ではないか）。
pub fn is_named_pipe_client(f: &File) -> bool {
    let h = HANDLE(f.as_raw_handle());
    let mut flags = NAMED_PIPE_MODE(0);
    // SAFETY: h は開いているハンドル。flags は呼び出しのあいだ生きている
    unsafe {
        GetFileType(h) == FILE_TYPE_PIPE
            && GetNamedPipeInfo(h, Some(&mut flags), None, None, None).is_ok()
            && flags.0 & PIPE_SERVER_END.0 == 0
    }
}

/// ブリッジ側：パイプを読み書き（`GENERIC_READ | GENERIC_WRITE`）で開く（user モード）。
/// エージェントが動いていなければ `Ok(None)`。
///
/// 名前がローカルの Named Pipe の形でなければ開かない。開いたあとも、ハンドルが Named Pipe の
/// クライアント側であることを確かめ、違えば何も書かずに閉じる。
pub fn connect(name: &str) -> Result<Option<File>, String> {
    connect_with(name, None)
}

/// `FILE_GENERIC_READ`（所有者の取得に要る `READ_CONTROL` を含む）。
const FILE_GENERIC_READ: u32 = 0x0012_0089;
/// `FILE_WRITE_DATA`。
const FILE_WRITE_DATA: u32 = 0x0000_0002;

/// ブリッジ側：サービスのパイプ（[`crate::pipe::SERVICE_PIPE_NAME`]）を、`FILE_GENERIC_READ` と
/// `FILE_WRITE_DATA` だけを求めて開く（ADR 0011 の 2「パイプの開き方」）。サービスが動いていなければ
/// `Ok(None)`。ほかは [`connect`] と同じ。
pub fn connect_service() -> Result<Option<File>, String> {
    connect_with(
        crate::pipe::SERVICE_PIPE_NAME,
        Some(FILE_GENERIC_READ | FILE_WRITE_DATA),
    )
}

/// `access` が `Some` なら、その権利だけを求めて開く。`None` なら読み書き。
fn connect_with(name: &str, access: Option<u32>) -> Result<Option<File>, String> {
    if !crate::pipe::is_local_pipe_name(name) {
        return Err(
            "ローカルの Named Pipe の名前（\\\\.\\pipe\\<名前>）ではないので開きません".to_string(),
        );
    }
    const ERROR_FILE_NOT_FOUND: i32 = 2;
    const ERROR_PIPE_BUSY: i32 = 231;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        // SECURITY_IDENTIFICATION：サーバーにはクライアントの識別だけを許し、
        // なりすまし（偽装してほかの資源を使うこと）はさせない
        let mut opts = OpenOptions::new();
        match access {
            Some(mask) => opts.access_mode(mask),
            None => opts.read(true).write(true),
        };
        let r = opts
            .security_qos_flags(SECURITY_SQOS_PRESENT.0 | SECURITY_IDENTIFICATION.0)
            .open(name);
        match r {
            Ok(f) if is_named_pipe_client(&f) => return Ok(Some(f)),
            Ok(_) => {
                return Err("開いたものが Named Pipe ではないので、何も送らずに閉じます".into());
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && Instant::now() < deadline => {
                // SAFETY: 名前の文字列は呼び出しのあいだ生きている
                unsafe {
                    let _ = WaitNamedPipeW(&HSTRING::from(name), 1000);
                }
            }
            Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND) => return Ok(None),
            Err(e) => return Err(format!("open pipe: {e}")),
        }
    }
}

/// ブリッジ側：開いたパイプの所有者が現在ユーザーかを確かめる。
pub fn owner_is_current_user(pipe: &File) -> Result<bool, String> {
    let me = current_user()?;
    // SAFETY: 返された記述子は LocalFree で解放する。owner はその記述子の中を指す
    unsafe {
        let mut owner = PSID::default();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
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

/// 開いたパイプの所有者と DACL を SDDL で返す（診断用）。
pub fn security_sddl(pipe: &File) -> Result<String, String> {
    // SAFETY: 返された記述子と文字列は LocalFree で解放する
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let rc = GetSecurityInfo(
            HANDLE(pipe.as_raw_handle()),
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
