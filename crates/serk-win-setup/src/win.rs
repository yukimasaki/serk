//! `serk-setup.exe` の流れ（Windows だけ）。
//!
//! 1. DLL を System32 からだけ読むようにする。昇格していること、Windows Hello が使えることを、MSI より前に確かめる
//! 2. 入っている版を UpgradeCode で調べ（`msi.dll` は System32 から明示して読み込む）、無いか古ければ、
//!    埋め込んだ MSI を管理者だけが使える新しい一時フォルダに書き、SHA-256 を照らしてから `msiexec` で流す
//!    MSI が 3010（再起動が要る）を返したとき、または置き場所の実行ファイルの置き換えが再起動待ちのときは、
//!    古い実行ファイルで登録しないよう、ここで止めて再起動を頼む
//! 3. `%ProgramFiles%\serk\serk-win-agent.exe enroll --setup` を流す（昇格したトークンをそのまま引き継ぐ。
//!    利用者の SID は同じ）
//! 4. 置いたブリッジ（`serk-wsl-bridge.exe --service`）に `ping` を送り、サービスモードで登録済みと返ることを確かめる
//!
//! どこで止まっても、MSI が入ったあとなら、もう一度流せば 2 を飛ばして 3 からやり直せる。

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};

use sha2::{Digest, Sha256};
use windows::Security::Credentials::KeyCredentialManager;
use windows::Win32::Foundation::{FreeLibrary, HMODULE};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW, SetDefaultDllDirectories,
};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_MULTI_SZ, RegGetValueW};
use windows::Win32::System::SystemInformation::{GetSystemDirectoryW, GetSystemWindowsDirectoryW};
use windows::core::{HSTRING, PCWSTR, PWSTR, s};

use serk_win_agent::svcdata::{AGENT_EXE, INSTALL_FILES};
use serk_win_agent::win::svcdir;
use serk_win_agent::win::sys::{is_elevated, keep_mta};

use crate::{EMBEDDED, Embedded, InstallPlan, PING_REQUEST, UPGRADE_CODE};

const BRIDGE_EXE: &str = "serk-wsl-bridge.exe";
const ERROR_NO_MORE_ITEMS: u32 = 259;

/// 終わり方。
enum Done {
    /// 入れて登録し、確かめた。
    Ready,
    /// MSI は入ったが、ファイルの置き換えが再起動まで保留された。登録はまだ。
    RebootFirst,
}

pub fn main() -> ExitCode {
    let no_pause = std::env::args().skip(1).any(|a| a == "--no-pause");
    let code = match run() {
        Ok(Done::Ready) => {
            println!();
            println!(
                "serk のサービスモードを使い始められます。WSL で `serk agent status` を流すと、サービスモードになっていることが分かります。"
            );
            ExitCode::SUCCESS
        }
        Ok(Done::RebootFirst) => {
            println!();
            println!(
                "ファイルの置き換えを済ませるため、Windows を再起動してから、もう一度 serk-setup.exe を流してください（MSI は飛ばして、登録から続けます）。"
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!();
            eprintln!("serk-setup: {e}");
            ExitCode::FAILURE
        }
    };
    if !no_pause {
        println!();
        println!("Enter キーで閉じます");
        let _ = std::io::stdin().read_line(&mut String::new());
    }
    code
}

fn run() -> Result<Done, String> {
    // SAFETY: 引数は定数。このあと読む DLL を System32 からだけにする（同じフォルダに置かれた DLL を、
    // 昇格したこのプロセスが読まないように）
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) }
        .map_err(|e| format!("SetDefaultDllDirectories: {e}"))?;
    keep_mta();
    let embedded = EMBEDDED.ok_or(
        "この serk-setup.exe には MSI が入っていません（リリースのジョブでビルドしたものを使ってください）",
    )?;
    if !is_elevated()? {
        return Err("管理者として（昇格して）流してください".into());
    }
    let supported = KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.join())
        .map_err(|e| format!("Windows Hello を確かめられません: {e}"))?;
    if !supported {
        return Err(
            "この端末では Windows Hello が使えません。設定の「サインイン オプション」で PIN か生体認証を設定してから流してください（何も入れていません）"
                .into(),
        );
    }

    // 2. MSI
    let installed = installed_version()?;
    match crate::install_plan(installed.as_deref(), embedded.version)? {
        InstallPlan::AlreadyInstalled => {
            println!("serk {} は入っています。登録から続けます", embedded.version);
        }
        InstallPlan::NewerInstalled(v) => {
            println!(
                "新しい serk {v} が入っています（この setup は {}）。入れ直さずに、登録から続けます",
                embedded.version
            );
        }
        InstallPlan::Install => {
            println!("serk {} を入れます", embedded.version);
            if install_msi(&embedded)? {
                return Ok(Done::RebootFirst);
            }
        }
        InstallPlan::Upgrade(v) => {
            println!("serk {v} を {} に上げます", embedded.version);
            // 置き換えが再起動まで保留されたら、古い実行ファイルで登録や確かめをしない
            if install_msi(&embedded)? {
                return Ok(Done::RebootFirst);
            }
        }
    }

    // 3. 登録
    let dir = svcdir::install_dir()?;
    // MSI を飛ばしたときも、前の 3010 のあとで再起動していなければ、実行ファイルは古いまま
    if crate::has_pending_replacement(
        pending_renames()?.iter().map(String::as_str),
        &dir.display().to_string(),
    ) {
        return Ok(Done::RebootFirst);
    }
    if !svcdir::verify_install(&dir, true)? {
        return Err(format!("{} がありません", dir.display()));
    }
    for name in INSTALL_FILES {
        if !svcdir::verify_install(&dir.join(name), false)? {
            return Err(format!("{} がありません", dir.join(name).display()));
        }
    }
    println!();
    println!("Windows Hello の承認の鍵を登録します");
    let status = Command::new(dir.join(AGENT_EXE))
        .args(["enroll", "--setup"])
        .status()
        .map_err(|e| format!("{AGENT_EXE} を起動できません: {e}"))?;
    if !status.success() {
        return Err(format!(
            "登録できませんでした（{status}）。serk は入っています。もう一度 serk-setup.exe を流すと、登録からやり直します"
        ));
    }

    // 4. 自己確認
    self_check(&dir)?;
    println!("ブリッジからサービスにつなぎ、サービスモードで登録済みであることを確かめました");
    Ok(Done::Ready)
}

/// 埋め込んだ MSI を一時フォルダに書いて流す。成功なら、再起動が要るか。
fn install_msi(embedded: &Embedded) -> Result<bool, String> {
    let tmp = create_temp_dir()?;

    let msi = tmp.join(format!("serk-{}-x64.msi", embedded.version));
    let log = tmp.join("install.log");
    let result = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&msi)
            .map_err(|e| format!("{} を書けません: {e}", msi.display()))?;
        f.write_all(embedded.msi)
            .and_then(|()| f.sync_all())
            .map_err(|e| format!("{} を書けません: {e}", msi.display()))?;
        drop(f);
        // 書いたものを読み直して照らす（msiexec に渡すのは、照らしたこのファイル）
        let mut written = Vec::new();
        std::fs::File::open(&msi)
            .and_then(|mut f| f.read_to_end(&mut written))
            .map_err(|e| format!("{} を読めません: {e}", msi.display()))?;
        let hex: String = Sha256::digest(&written)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if hex != embedded.sha256 {
            return Err(
                "一時フォルダに書いた MSI の SHA-256 が、埋め込んだものと違います".to_string(),
            );
        }
        let msiexec = system_dir()?.join("msiexec.exe");
        let status = Command::new(&msiexec)
            .arg("/i")
            .arg(&msi)
            .args(["/qb", "/norestart", "/l*v"])
            .arg(&log)
            .status()
            .map_err(|e| format!("{} を起動できません: {e}", msiexec.display()))?;
        crate::msiexec_outcome(status.code().unwrap_or(-1))
    })();
    match &result {
        Ok(_) => {
            let _ = std::fs::remove_dir_all(&tmp);
        }
        Err(_) => {
            let _ = std::fs::remove_file(&msi);
            eprintln!("MSI のログ: {}", log.display());
        }
    }
    result
}

/// 置いたブリッジで `ping` を送り、サービスモードで登録済みかを確かめる。
fn self_check(dir: &Path) -> Result<(), String> {
    let mut child = Command::new(dir.join(BRIDGE_EXE))
        .arg("--service")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("{BRIDGE_EXE} を起動できません: {e}"))?;
    let mut line = String::new();
    {
        let mut stdin = child.stdin.take().ok_or("ブリッジの標準入力を開けません")?;
        stdin
            .write_all(PING_REQUEST.as_bytes())
            .map_err(|e| format!("ブリッジに書けません: {e}"))?;
        // 閉じると、ブリッジは応答を返してから終わる
    }
    if let Some(out) = child.stdout.take() {
        BufReader::new(out)
            .read_line(&mut line)
            .map_err(|e| format!("ブリッジから読めません: {e}"))?;
    }
    let status = child
        .wait()
        .map_err(|e| format!("ブリッジの終わりを待てません: {e}"))?;
    if line.trim().is_empty() {
        return Err(format!(
            "ブリッジがサービスにつなげませんでした（{status}）。サービス serk-agent が動いているか確かめてください"
        ));
    }
    crate::check_ping(&line)
}

type MsiEnumRelatedProductsW = unsafe extern "system" fn(PCWSTR, u32, u32, PWSTR) -> u32;
type MsiGetProductInfoW = unsafe extern "system" fn(PCWSTR, PCWSTR, PWSTR, *mut u32) -> u32;

/// System32 の DLL。閉じるときに解放する。
struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: LoadLibraryExW で開いたモジュール
        unsafe {
            let _ = FreeLibrary(self.0);
        }
    }
}

/// UpgradeCode で入っている serk の版を調べる。いくつもあれば、いちばん新しいもの。
fn installed_version() -> Result<Option<String>, String> {
    // SAFETY: msi.dll は System32 からだけ読む。関数の型は Windows SDK の宣言どおり。バッファの大きさを渡す
    unsafe {
        let lib = Library(
            LoadLibraryExW(
                &HSTRING::from("msi.dll"),
                None,
                LOAD_LIBRARY_SEARCH_SYSTEM32,
            )
            .map_err(|e| format!("msi.dll を読めません: {e}"))?,
        );
        let enum_related = GetProcAddress(lib.0, s!("MsiEnumRelatedProductsW"))
            .ok_or("MsiEnumRelatedProductsW がありません")?;
        let enum_related: MsiEnumRelatedProductsW =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(enum_related);
        let get_info = GetProcAddress(lib.0, s!("MsiGetProductInfoW"))
            .ok_or("MsiGetProductInfoW がありません")?;
        let get_info: MsiGetProductInfoW =
            std::mem::transmute::<unsafe extern "system" fn() -> isize, _>(get_info);

        let upgrade = HSTRING::from(UPGRADE_CODE);
        let attr = HSTRING::from("VersionString");
        let mut best: Option<String> = None;
        for index in 0u32.. {
            let mut product = [0u16; 39];
            let r = enum_related(
                PCWSTR(upgrade.as_ptr()),
                0,
                index,
                PWSTR(product.as_mut_ptr()),
            );
            if r == ERROR_NO_MORE_ITEMS {
                break;
            }
            if r != 0 {
                return Err(format!("MsiEnumRelatedProductsW: エラー {r}"));
            }
            let mut buf = [0u16; 64];
            let mut len = buf.len() as u32;
            let r = get_info(
                PCWSTR(product.as_ptr()),
                PCWSTR(attr.as_ptr()),
                PWSTR(buf.as_mut_ptr()),
                &mut len,
            );
            if r != 0 {
                return Err(format!("MsiGetProductInfoW: エラー {r}"));
            }
            let v = String::from_utf16_lossy(&buf[..len as usize]);
            let newer = match (&best, crate::parse_version(&v)) {
                (_, None) => return Err(format!("入っている serk の版（{v}）を読めません")),
                (None, Some(_)) => true,
                (Some(b), Some(nv)) => crate::parse_version(b).is_none_or(|bv| nv > bv),
            };
            if newer {
                best = Some(v);
            }
        }
        Ok(best)
    }
}

/// 再起動のときに置き換える予定のファイル（`HKLM\SYSTEM\CurrentControlSet\Control\Session Manager` の
/// `PendingFileRenameOperations`）。無ければ空。
fn pending_renames() -> Result<Vec<String>, String> {
    const ERROR_FILE_NOT_FOUND: u32 = 2;
    let key = HSTRING::from(r"SYSTEM\CurrentControlSet\Control\Session Manager");
    let value = HSTRING::from("PendingFileRenameOperations");
    let mut len = 0u32;
    // SAFETY: 1 回目は大きさを得る。2 回目は得た大きさのバッファを渡す
    unsafe {
        let r = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_MULTI_SZ,
            None,
            None,
            Some(&mut len),
        );
        if r.0 == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        r.ok()
            .map_err(|e| format!("PendingFileRenameOperations を読めません: {e}"))?;
        let mut buf = vec![0u16; (len as usize).div_ceil(2) + 1];
        let mut len = (buf.len() * 2) as u32;
        let r = RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &key,
            &value,
            RRF_RT_REG_MULTI_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut len),
        );
        if r.0 == ERROR_FILE_NOT_FOUND {
            return Ok(Vec::new());
        }
        r.ok()
            .map_err(|e| format!("PendingFileRenameOperations を読めません: {e}"))?;
        let words = &buf[..(len as usize / 2).min(buf.len())];
        Ok(words
            .split(|&c| c == 0)
            .map(String::from_utf16_lossy)
            .collect())
    }
}

/// `%SystemRoot%`（環境変数は使わない）。
fn windows_dir() -> Result<PathBuf, String> {
    let mut buf = [0u16; 260];
    // SAFETY: バッファの大きさを渡す
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("Windows のフォルダを取れません".into());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// `%SystemRoot%\System32`（環境変数は使わない）。
fn system_dir() -> Result<PathBuf, String> {
    let mut buf = [0u16; 260];
    // SAFETY: バッファの大きさを渡す
    let n = unsafe { GetSystemDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n >= buf.len() {
        return Err("System32 のフォルダを取れません".into());
    }
    Ok(PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// 一時フォルダを新しく作る（`%SystemRoot%\Temp\serk-setup-<PID>-<時刻>`、SYSTEM と Administrators だけ）。
///
/// 名前は推測されてもよい：既にある名前（ほかのプロセスが先に作ったもの）は使わず、別の名前でやり直す。
/// 乱数を使わないのは、`bcrypt.dll`・`bcryptprimitives.dll`（KnownDLLs に無い）を import に入れないため
/// （ダウンロードしたフォルダに置かれた同じ名前の DLL を、起動のときに読ませない）。
fn create_temp_dir() -> Result<PathBuf, String> {
    let base = windows_dir()?.join("Temp");
    let mut last = String::new();
    for attempt in 0..16u32 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir = base.join(format!(
            "serk-setup-{}-{nanos:x}-{attempt}",
            std::process::id()
        ));
        match svcdir::create_new_admin_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) => last = e,
        }
    }
    Err(format!("一時フォルダを作れません: {last}"))
}
