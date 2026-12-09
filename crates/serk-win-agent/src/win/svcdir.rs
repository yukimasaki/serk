//! サービスモードのデータのフォルダ（`%ProgramData%\serk\agent\<SID>\`）の作成・確かめ・読み書き。
//!
//! 規則は [`crate::svcdata::check_protected`]（OS に依存しない）。ここでは Windows からその材料
//! （所有者・DACL・リパースポイントか）を読む。どれも `FILE_FLAG_OPEN_REPARSE_POINT` で開いた
//! ハンドルから読み、確かめたあとにリンクを差し替えられても、確かめていないものを読み書きしない。

use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};

use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::Storage::FileSystem::{
    CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
};
use windows::Win32::System::Com::CoTaskMemFree;
use windows::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, KF_FLAG_DEFAULT, SHGetKnownFolderPath,
};
use windows::core::HSTRING;

use super::sys::{SecurityDescriptor, sid_to_string, win_err};
use crate::svcdata::{
    AGENT_DIR, Ace, AceKind, INSTALL_DIR, Protection, ROOT_DIR, admin_only_dir_sddl, check_install,
    check_protected, check_protected_dir, check_secret, install_dir_sddl, is_secret_file,
    protected_dir_sddl,
};

const READ_CONTROL: u32 = 0x0002_0000;
const FILE_READ_ATTRIBUTES: u32 = 0x0080;

/// `%ProgramData%\serk\agent`。
pub fn agent_dir() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_ProgramData)?
        .join(ROOT_DIR)
        .join(AGENT_DIR))
}

/// Windows が管理するフォルダの場所（`SHGetKnownFolderPath`）。環境変数は使わない（昇格したプロセスでも、
/// 環境変数は呼び出し元が書き換えられるため）。
fn known_folder(id: &windows::core::GUID) -> Result<PathBuf, String> {
    // SAFETY: 返された文字列は CoTaskMemFree で解放する
    unsafe {
        let p = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, None)
            .map_err(|e| win_err("SHGetKnownFolderPath", &e))?;
        let s = p.to_string();
        CoTaskMemFree(Some(p.0 as *const c_void));
        s.map(PathBuf::from).map_err(|e| e.to_string())
    }
}

/// リンクをたどらずに開く（フォルダも開けるよう `FILE_FLAG_BACKUP_SEMANTICS` を付ける）。
fn open_no_follow(path: &Path, opts: &mut OpenOptions) -> io::Result<File> {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
}

/// 開いたハンドルの所有者・DACL・リパースポイントかを読む。
fn protection_of(f: &File) -> Result<Protection, String> {
    let attrs = f
        .metadata()
        .map_err(|e| format!("属性を読めない: {e}"))?
        .file_attributes();
    // SAFETY: 返された記述子は LocalFree で解放する。owner と dacl は記述子の中を指す
    unsafe {
        let mut owner = PSID::default();
        let mut dacl: *mut ACL = std::ptr::null_mut();
        let mut sd = PSECURITY_DESCRIPTOR::default();
        let rc = GetSecurityInfo(
            HANDLE(f.as_raw_handle()),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            Some(&mut owner),
            None,
            Some(&mut dacl),
            None,
            Some(&mut sd),
        );
        if rc.is_err() {
            return Err(format!("GetSecurityInfo: win32 error {}", rc.0));
        }
        let result = (|| {
            let owner = sid_to_string(owner)?;
            let dacl = if dacl.is_null() {
                None
            } else {
                let mut aces = Vec::new();
                for i in 0..u32::from((*dacl).AceCount) {
                    let mut ace: *mut c_void = std::ptr::null_mut();
                    GetAce(dacl, i, &mut ace).map_err(|e| win_err("GetAce", &e))?;
                    let header = &*(ace as *const ACE_HEADER);
                    // ACCESS_ALLOWED_ACE と ACCESS_DENIED_ACE は同じ形（Mask と SidStart）
                    let kind = match header.AceType {
                        0 => AceKind::Allowed,
                        1 => AceKind::Denied,
                        t => {
                            aces.push(Ace {
                                kind: AceKind::Other(t),
                                mask: 0,
                                sid: String::new(),
                            });
                            continue;
                        }
                    };
                    let a = &*(ace as *const ACCESS_ALLOWED_ACE);
                    let sid = PSID(&a.SidStart as *const u32 as *mut c_void);
                    aces.push(Ace {
                        kind,
                        mask: a.Mask,
                        sid: sid_to_string(sid)?,
                    });
                }
                Some(aces)
            };
            Ok(Protection {
                owner,
                dacl,
                reparse_point: attrs & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0,
                directory: attrs & FILE_ATTRIBUTE_DIRECTORY.0 != 0,
            })
        })();
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        result
    }
}

/// `path` を、サービスのデータとして使ってよいかを確かめる。無ければ `Ok(false)`。
pub fn verify(path: &Path, service_sid: &str) -> Result<bool, String> {
    let f = match open_no_follow(
        path,
        OpenOptions::new().access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES),
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: 開けない: {e}", path.display())),
    };
    check_protected_dir(&protection_of(&f)?, service_sid)
        .map(|()| true)
        .map_err(|m| format!("{}: {m}", path.display()))
}

/// `%ProgramData%\serk` と `agent` を確かめる。どちらかが無ければ `Ok(false)`（インストールされていない）。
pub fn verify_root(agent: &Path, service_sid: &str) -> Result<bool, String> {
    let root = agent.parent().ok_or("agent のフォルダの親がありません")?;
    Ok(verify(root, service_sid)? && verify(agent, service_sid)?)
}

/// 利用者のフォルダ（`agent\<SID>`）を確かめる。無ければ `Ok(None)`（登録していない）。
pub fn user_dir(
    agent: &Path,
    user_sid: &str,
    service_sid: &str,
) -> Result<Option<PathBuf>, String> {
    if !crate::pipe::is_valid_sid_string(user_sid) {
        return Err("利用者の SID の形が想定と違います".into());
    }
    let dir = agent.join(user_sid);
    Ok(verify(&dir, service_sid)?.then_some(dir))
}

/// 継承を切った DACL（サービスの SID・`SY`・`BA`）でフォルダを作る。既にあれば、確かめるだけ。
///
/// 所有者は作ったプロセスのトークンの既定の所有者になる（インストーラーと `enroll` は BA）。
pub fn create_protected_dir(path: &Path, service_sid: &str) -> Result<(), String> {
    let sddl = protected_dir_sddl(service_sid).ok_or("サービスの SID の形が想定と違います")?;
    create_dir_with(path, &sddl)?;
    if verify(path, service_sid)? {
        Ok(())
    } else {
        Err(format!(
            "{}: 作ったフォルダが見つかりません",
            path.display()
        ))
    }
}

/// 新しいフォルダを、SYSTEM と Administrators だけが使える DACL（[`admin_only_dir_sddl`]）で作る。
/// 既にあれば止まる（ほかのプロセスが先に作った場所を使わない。`serk-setup.exe` の一時フォルダ）。
pub fn create_new_admin_dir(path: &Path) -> Result<(), String> {
    let sd = SecurityDescriptor::from_sddl(&admin_only_dir_sddl())?;
    let sa = sd.attributes();
    // SAFETY: 名前と sa は呼び出しのあいだ生きている
    unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&sa)) }
        .map_err(|e| format!("{}: {}", path.display(), win_err("CreateDirectoryW", &e)))
}

/// `sddl` でフォルダを作る。既にあれば何もしない（確かめは呼び出し側）。
fn create_dir_with(path: &Path, sddl: &str) -> Result<(), String> {
    let sd = SecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.attributes();
    // SAFETY: 名前と sa は呼び出しのあいだ生きている
    let created = unsafe { CreateDirectoryW(&HSTRING::from(path.as_os_str()), Some(&sa)) };
    match created {
        Ok(()) => Ok(()),
        Err(e) if e.code() == ERROR_ALREADY_EXISTS.to_hresult() => Ok(()),
        Err(e) => Err(win_err("CreateDirectoryW", &e)),
    }
}

/// `%ProgramFiles%\serk`。
pub fn install_dir() -> Result<PathBuf, String> {
    Ok(known_folder(&FOLDERID_ProgramFiles)?.join(INSTALL_DIR))
}

/// 実行ファイルを、確かめたフォルダに置く（`service install`）。
///
/// 置き先に既にあるもの（リンクかもしれない）には書かない。同じフォルダに新しい一時ファイルを
/// `create_new` で作って中身を書き、[`check_install`] の規則で確かめてから、名前を置き換える
/// （置き換え先がリンクなら、リンクそのものを置き換える）。
pub fn install_file(dir: &Path, name: &str, src: &Path) -> Result<(), String> {
    let data = std::fs::read(src).map_err(|e| format!("{} を読めません: {e}", src.display()))?;
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let result = (|| {
        let mut f = open_no_follow(
            &tmp,
            OpenOptions::new().read(true).write(true).create_new(true),
        )
        .map_err(|e| e.to_string())?;
        f.write_all(&data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        drop(f);
        if !verify_install(&tmp, false)? {
            return Err("一時ファイルが見つかりません".to_string());
        }
        fs::rename(&tmp, dir.join(name)).map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("{name} を置けません: {e}"))
}

/// 実行ファイルを置くフォルダかファイルを、[`check_install`] の規則で確かめる。無ければ `Ok(false)`。
/// `directory` なら、フォルダであることも求める。
pub fn verify_install(path: &Path, directory: bool) -> Result<bool, String> {
    let f = match open_no_follow(
        path,
        OpenOptions::new().access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES),
    ) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(format!("{}: 開けない: {e}", path.display())),
    };
    let p = protection_of(&f)?;
    if directory && !p.directory {
        return Err(format!("{}: フォルダではない", path.display()));
    }
    if !directory && p.directory {
        return Err(format!("{}: ファイルではない", path.display()));
    }
    check_install(&p)
        .map(|()| true)
        .map_err(|m| format!("{}: {m}", path.display()))
}

/// 実行ファイルを置くフォルダを作る（[`install_dir_sddl`]）。既にあれば確かめるだけ。
pub fn create_install_dir(path: &Path) -> Result<(), String> {
    create_dir_with(path, &install_dir_sddl())?;
    if verify_install(path, true)? {
        Ok(())
    } else {
        Err(format!(
            "{}: 作ったフォルダが見つかりません",
            path.display()
        ))
    }
}

/// ファイルの規則。秘密のファイル（アンロック鍵・封印した鍵）は、信頼する SID 以外への読み取りも断る。
fn check_file(name: &str, p: &Protection, service_sid: &str) -> Result<(), String> {
    if is_secret_file(name) {
        check_secret(p, service_sid)
    } else {
        check_protected(p, service_sid)
    }
}

/// 確かめたフォルダの中のファイルを読む。無ければ `Ok(None)`。
///
/// 開いたハンドルで、ファイル自体の所有者・DACL・リパースポイントかも確かめる（フォルダの DACL が
/// 正しくても、管理者が写したファイルなどに、利用者への書き込みが個別に残っていることがあるため）。
pub fn read_file(dir: &Path, name: &str, service_sid: &str) -> Result<Option<Vec<u8>>, String> {
    let path = dir.join(name);
    let mut f = match open_no_follow(&path, OpenOptions::new().read(true)) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("read {name}: {e}")),
    };
    let meta = f.metadata().map_err(|e| format!("read {name}: {e}"))?;
    if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || meta.is_dir() {
        return Err(format!("{name} が普通のファイルではないので使いません"));
    }
    check_file(name, &protection_of(&f)?, service_sid)
        .map_err(|m| format!("{name} を使いません: {m}"))?;
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf)
        .map_err(|e| format!("read {name}: {e}"))?;
    Ok(Some(buf))
}

/// 確かめたフォルダの中のファイルを、一時ファイルに書いてから置き換える。
///
/// 一時ファイルは `create_new` で作る（既にある名前、リンクを開かない）。DACL はフォルダから継承し、
/// 置き換える前に、[`read_file`] と同じ規則で確かめる。
pub fn write_file(dir: &Path, name: &str, data: &[u8], service_sid: &str) -> Result<(), String> {
    let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
    let target = dir.join(name);
    let result = (|| {
        let mut f = open_no_follow(
            &tmp,
            OpenOptions::new().read(true).write(true).create_new(true),
        )?;
        let checked = protection_of(&f).and_then(|p| check_file(name, &p, service_sid));
        if let Err(m) = checked {
            return Err(io::Error::other(m));
        }
        f.write_all(data)?;
        f.sync_all()?;
        drop(f);
        // MoveFileExW(MOVEFILE_REPLACE_EXISTING)。置き換え先がリンクなら、リンクそのものを置き換える
        fs::rename(&tmp, &target)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result.map_err(|e| format!("write {name}: {e}"))
}

/// 確かめたフォルダの中のファイルを消す。無ければ何もしない（リンクなら、リンクそのものを消す）。
pub fn remove_file(dir: &Path, name: &str) -> Result<(), String> {
    match fs::remove_file(dir.join(name)) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("remove {name}: {e}")),
    }
}

/// 確かめたフォルダの中に、共有なしで開くロックのファイルを作る。閉じると消える
/// （`FILE_FLAG_DELETE_ON_CLOSE`）。ほかのプロセスが開いていれば `Ok(None)`。
///
/// フォルダは管理者だけが書けるので、昇格していないコードは先に作って塞げない。
pub fn lock_file(dir: &Path, name: &str) -> Result<Option<File>, String> {
    const DELETE: u32 = 0x0001_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const FILE_FLAG_DELETE_ON_CLOSE: u32 = 0x0400_0000;
    const ERROR_SHARING_VIOLATION: i32 = 32;
    match OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(GENERIC_WRITE | DELETE)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT.0 | FILE_FLAG_DELETE_ON_CLOSE)
        .open(dir.join(name))
    {
        Ok(f) => {
            let meta = f.metadata().map_err(|e| format!("lock {name}: {e}"))?;
            if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 != 0 || meta.is_dir() {
                return Err(format!("{name} が普通のファイルではないので使いません"));
            }
            Ok(Some(f))
        }
        Err(e) if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) => Ok(None),
        Err(e) => Err(format!("lock {name}: {e}")),
    }
}
