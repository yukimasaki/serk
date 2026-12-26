//! `serk-win-agent.exe installer prepare`・`verify`・`cleanup`：インストーラー（MSI）が、ファイルを置く前と
//! 置いたあと、アンインストールが確定したあとに流す（#44、#102）。
//!
//! `verify` は、`InstallFiles` のあと・`StartServices` の前に流し、置いたフォルダとファイルの DACL を確かめる
//! （[`verify`]）。`cleanup` は、アンインストールが確定したあと（commit のカスタムアクション）に流し、空になった
//! `%ProgramFiles%\serk` を消す（[`cleanup`]）。以下は `prepare`。
//!
//! MSI の deferred のカスタムアクション（`Impersonate="no"`、SYSTEM）から、`InstallFiles` と
//! `CreateFolders` より前に呼ぶ。MSI の `LockPermissions`・`MsiLockPermissionsEx` は既にあるフォルダにも
//! DACL を当てて「直して使う」ことになるので使わず、ここで #40 の規則で作るか確かめ、通らなければ止まる
//! （止まると MSI は何も置かずに終わる。中身は消さない）。
//!
//! 0. MSI が解決した置き場所（`--install-dir "[INSTALLFOLDER]"`）が `%ProgramFiles%\serk` であることを確かめる
//!    （`INSTALLFOLDER` を上書きして別の場所に置くと、確かめていないフォルダにサービスを登録することになり、
//!    ブリッジもそこを使わないため）
//! 1. `%ProgramFiles%\serk` を作る（既にあれば所有者・DACL・リパースポイントを確かめる）。中に
//!    インストーラーが置くもの以外があれば止まる
//! 2. `%ProgramData%\serk` と `agent` を作る（既にあれば確かめる）。サービスはまだ登録されていないので、
//!    サービスの SID は名前から計算する（[`crate::installer::virtual_account_sid`]）。登録されていれば
//!    （アップグレード）、引いた SID と同じかも確かめる

use std::os::windows::fs::MetadataExt;
use std::process::ExitCode;

use super::svcdir;
use super::sys::{current_user_sid_string, is_elevated, lookup_account_sid};
use crate::installer::{
    check_install_entries, check_installed_entries, check_msi_install_dir, virtual_account_sid,
};
use crate::pipe::{SERVICE_ACCOUNT, SERVICE_NAME};
use crate::svcdata::SID_SYSTEM;

const USAGE: &str = "使い方: serk-win-agent.exe installer (prepare | verify) [--install-dir <MSI の置き場所>] | installer cleanup（インストーラーが SYSTEM で流します）";

pub fn main(args: &[String]) -> ExitCode {
    let r = match args {
        [cmd] if cmd == "prepare" => prepare(None),
        [cmd, flag, dir] if cmd == "prepare" && flag == "--install-dir" => prepare(Some(dir)),
        [cmd] if cmd == "verify" => verify(None),
        [cmd, flag, dir] if cmd == "verify" && flag == "--install-dir" => verify(Some(dir)),
        [cmd] if cmd == "cleanup" => cleanup(),
        _ => Err(USAGE.into()),
    };
    match r {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serk-win-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn require_admin_or_system() -> Result<(), String> {
    if !is_elevated()? && current_user_sid_string()? != SID_SYSTEM {
        return Err("管理者として（昇格して）か、SYSTEM で実行してください".into());
    }
    Ok(())
}

/// `%ProgramFiles%\serk` の中の名前。
fn entries(dir: &std::path::Path) -> Result<Vec<String>, String> {
    let mut names = Vec::new();
    for entry in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        names.push(entry.file_name().to_string_lossy().into_owned());
    }
    Ok(names)
}

/// `installer cleanup`：アンインストールが確定したあと（commit のカスタムアクション）に流し、`%ProgramFiles%\serk` が
/// 空なら消す（#102）。確定の前に消すと、途中で巻き戻ったときに MSI がフォルダを継いだ DACL で作り直すため。
///
/// フォルダは `prepare` が `CreateFolders` より前に作るので、MSI は自分で作ったフォルダとして扱わず、
/// アンインストールで消さない。MSI の `RemoveFolder` は `INSTALLFOLDER` を消す先にするので、アンインストールの
/// ときに上書きされると、確かめずに別の空のフォルダを消す。ここでは `prepare`・`verify` と同じく、置き場所を
/// 既知のフォルダから求める（[`svcdir::install_dir`]）。中に何か残っていれば（再起動待ちのファイル、
/// 利用者が置いたものなど）、消さずに残す。リパースポイントなら、たどらずに残す。
fn cleanup() -> Result<(), String> {
    require_admin_or_system()?;
    let dir = svcdir::install_dir()?;
    let meta = match std::fs::symlink_metadata(&dir) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    };
    // FILE_ATTRIBUTE_REPARSE_POINT
    let reparse = meta.file_attributes() & 0x400 != 0;
    if !meta.is_dir() || reparse {
        println!("{} はフォルダではないので、残します", dir.display());
        return Ok(());
    }
    if !entries(&dir)?.is_empty() {
        println!("{} は空でないので、残します", dir.display());
        return Ok(());
    }
    std::fs::remove_dir(&dir).map_err(|e| format!("{} を削除できません: {e}", dir.display()))
}

/// `installer verify`：MSI がファイルを置いたあと、サービスを登録して起動する前に流す（ADR 0011 の段取り 6 の
/// 「`Program Files` に置いたあとの DACL の確かめ」）。`%ProgramFiles%\serk` とその中のファイルが、管理者だけが
/// 書ける規則（`verify_install`）を満たし、置くものがちょうどそろっていることを確かめる。通らなければ止まり、
/// MSI は 1603 で巻き戻す。
fn verify(msi_dir: Option<&str>) -> Result<(), String> {
    require_admin_or_system()?;
    let dir = svcdir::install_dir()?;
    if let Some(msi_dir) = msi_dir {
        check_msi_install_dir(msi_dir, &dir.display().to_string())?;
    }
    if !svcdir::verify_install(&dir, true)? {
        return Err(format!("{} がありません", dir.display()));
    }
    let names = entries(&dir)?;
    check_installed_entries(names.iter().map(String::as_str))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    for name in &names {
        if !svcdir::verify_install(&dir.join(name), false)? {
            return Err(format!("{} がありません", dir.join(name).display()));
        }
    }
    println!("{} と、置いたファイルを確認しました", dir.display());
    Ok(())
}

fn prepare(msi_dir: Option<&str>) -> Result<(), String> {
    require_admin_or_system()?;

    // 1. 実行ファイルを置くフォルダ
    let dir = svcdir::install_dir()?;
    if let Some(msi_dir) = msi_dir {
        check_msi_install_dir(msi_dir, &dir.display().to_string())?;
    }
    svcdir::create_install_dir(&dir)?;
    let names = entries(&dir)?;
    check_install_entries(names.iter().map(String::as_str))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    // 置いてあるもの（アップグレード）も、管理者だけが書けることを確かめる
    for name in &names {
        svcdir::verify_install(&dir.join(name), false)?;
    }
    println!("{} を確認しました", dir.display());

    // 2. データのフォルダ
    let service_sid = virtual_account_sid(SERVICE_NAME)?;
    if let Ok(looked_up) = lookup_account_sid(SERVICE_ACCOUNT) {
        let looked_up = looked_up.to_string_sid()?;
        if looked_up != service_sid {
            return Err(format!(
                "{SERVICE_ACCOUNT} の SID（{looked_up}）が、名前から計算した SID（{service_sid}）と違います"
            ));
        }
    }
    let agent = svcdir::agent_dir()?;
    let root = agent.parent().ok_or("agent のフォルダの親がありません")?;
    svcdir::create_protected_dir(root, &service_sid)
        .map_err(|e| format!("{e}（中身は削除していません）"))?;
    svcdir::create_protected_dir(&agent, &service_sid)
        .map_err(|e| format!("{e}（中身は削除していません）"))?;
    println!("{} を用意しました", agent.display());
    Ok(())
}
