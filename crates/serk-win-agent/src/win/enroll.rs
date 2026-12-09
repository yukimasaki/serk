//! `serk-win-agent.exe enroll [--recreate] [--policy <path>]`：承認の鍵を作り、サービスに登録する（ADR 0011 の 3）。
//!
//! 利用者が、自分のアカウントで昇格して流す。昇格したプロセスが、その利用者の `KeyCredentialManager` で
//! 承認の鍵（[`APPROVAL_KEY_NAME`]）を自分で作り、SID と公開鍵を
//! `%ProgramData%\serk\agent\<SID>\enrollment.json` に書く。鍵の出所は「昇格したプロセスが自分で作った」
//! ことで担保する（昇格していない同じユーザーのコードは、このフォルダに書けない）。
//!
//! - 鍵が既にあるときは、作り直すかを `--recreate` で決める（無ければ止まる）。既にある鍵は、昇格して
//!   いないコードが作った可能性があるので、そのまま登録しない
//! - 既に登録してあれば止まる（登録し直しは #44）
//! - `--policy <path>` で、利用者のフォルダに `policy.json` を置ける（登録のときの初めのポリシー。
//!   `policy.version` は書かないので、版番号は変わらない。あとから変えるのは `set_policy`）
//!
//! 管理者が別のアカウントの端末（標準ユーザー）では使えない（ADR 0011 の 3）。

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use windows::Security::Credentials::KeyCredentialManager;
use windows::core::HSTRING;

use super::hello;
use super::svcdir;
use super::sys::{current_user_sid_string, is_elevated, lookup_account_sid};
use crate::approval::{APPROVAL_KEY_NAME, ApprovalKey};
use crate::pipe::SERVICE_ACCOUNT;
use crate::policy::PolicyConfig;
use crate::svcdata::{ENROLLMENT_FILE, Enrollment, POLICY_FILE};

const USAGE: &str =
    "使い方: serk-win-agent.exe enroll [--recreate] [--policy <path>]（管理者として）";

pub fn main(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serk-win-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut recreate = false;
    let mut policy = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--recreate" => recreate = true,
            "--policy" => policy = Some(it.next().ok_or("--policy には値が要ります")?.clone()),
            _ => return Err(USAGE.into()),
        }
    }
    if !is_elevated()? {
        return Err("自分のアカウントのまま、管理者として（昇格して）流してください".into());
    }
    // サービスが登録されていなければ、仮想アカウントの SID を引けない
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT)
        .map_err(|e| format!("サービスが登録されていません（先に service install）: {e}"))?
        .to_string_sid()?;
    let agent = svcdir::agent_dir()?;
    if !svcdir::verify_root(&agent, &service_sid)? {
        return Err(format!(
            "{} がありません（先に service install）",
            agent.display()
        ));
    }
    let sid = current_user_sid_string()?;
    let dir = agent.join(&sid);
    if svcdir::user_dir(&agent, &sid, &service_sid)?.is_some()
        && svcdir::read_file(&dir, ENROLLMENT_FILE, &service_sid)?.is_some()
    {
        return Err(format!(
            "この Windows ユーザー（{sid}）は既に登録してあります（登録し直しは、今はサービスを入れ直してから）"
        ));
    }
    let policy_bytes = match &policy {
        Some(path) => {
            let bytes = std::fs::read(path).map_err(|e| format!("{path} を読めません: {e}"))?;
            PolicyConfig::from_json(&bytes).map_err(|e| format!("{path}: {e}"))?;
            Some(bytes)
        }
        None => None,
    };

    // 承認の鍵：既にあれば、--recreate のときだけ消して作り直す
    if hello::open_existing(APPROVAL_KEY_NAME).is_ok() {
        if !recreate {
            return Err(format!(
                "Windows Hello の鍵 {APPROVAL_KEY_NAME} が既にあります。作り直すなら --recreate を付けてください\
                 （昇格していないプログラムが作った鍵かもしれないので、そのままは登録しません）"
            ));
        }
        KeyCredentialManager::DeleteAsync(&HSTRING::from(APPROVAL_KEY_NAME))
            .and_then(|op| op.join())
            .map_err(|e| format!("鍵 {APPROVAL_KEY_NAME} を消せません: {e}"))?;
        println!("Windows Hello の鍵 {APPROVAL_KEY_NAME} を消しました");
    }
    println!("Windows Hello で、承認の鍵 {APPROVAL_KEY_NAME} を作ります");
    let (credential, created) =
        hello::open_or_create(&sid, APPROVAL_KEY_NAME, None).map_err(|e| e.message)?;
    if !created {
        return Err(format!(
            "鍵 {APPROVAL_KEY_NAME} を作る前に、ほかのプログラムが作りました。もう一度 --recreate を付けて流してください"
        ));
    }
    let spki = hello::public_key_spki(&credential).map_err(|e| e.message)?;
    ApprovalKey::from_spki_der(&spki)?;

    svcdir::create_protected_dir(&dir, &service_sid)?;
    if let Some(bytes) = policy_bytes {
        svcdir::write_file(&dir, POLICY_FILE, &bytes, &service_sid)?;
        println!("{} を置きました", dir.join(POLICY_FILE).display());
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    svcdir::write_file(
        &dir,
        ENROLLMENT_FILE,
        &Enrollment::new(&sid, &spki, now).to_json(),
        &service_sid,
    )?;
    let fingerprint: String = Sha256::digest(&spki)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    println!(
        "登録しました（{}）。公開鍵の SHA-256: {fingerprint}",
        dir.join(ENROLLMENT_FILE).display()
    );
    Ok(())
}
