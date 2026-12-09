//! `serk-win-agent.exe enroll [--recreate] [--setup] [--policy <path>]`：承認の鍵を作り、サービスに登録する
//! （ADR 0011 の 3）。
//!
//! 利用者が、自分のアカウントで昇格して流す。昇格したプロセスが、その利用者の `KeyCredentialManager` で
//! 承認の鍵（[`APPROVAL_KEY_NAME`]）を自分で作り、SID と公開鍵を
//! `%ProgramData%\serk\agent\<SID>\enrollment.json` に書く。鍵の出所は「昇格したプロセスが自分で作った」
//! ことで担保する（昇格していない同じユーザーのコードは、このフォルダに書けない）。
//!
//! 登録と鍵の状態ごとにすることは [`crate::installer::enroll_action`] で決める（#44）。
//!
//! - 既にある鍵は、昇格していないコードが作った可能性があるので、登録と同じ公開鍵でなければそのまま
//!   登録しない。作り直すかは `--recreate` で決める
//! - 登録はあるが鍵が無い・違うとき（アンインストールのあとで鍵を消したなど）は、`--recreate` で作り直して
//!   登録し直す。封印した鍵とポリシーは残す（書き直すには昇格が要り、昇格できる人は範囲の外にいるため）。
//!   書き直したら、サービスを起動し直して、覚えている利用者の状態を読み直させる
//! - `--setup`（インストーラーが流す）：登録済みで鍵も同じなら何もせず成功する。登録をそろえるために、
//!   `--recreate` が無くても鍵を作り直す（インストーラーの昇格を、利用者の同意とみなす）
//! - 確かめから `enrollment.json` を書くまでを、利用者ごとの名前付き mutex（`Global\`）で直列にする。
//!   同じ利用者の `enroll` を並べて流すと、片方の登録のあとに、もう片方が鍵を消せるため
//! - `--policy <path>` で、利用者のフォルダに `policy.json` を置ける（登録のときの初めのポリシー。
//!   `policy.version` は書かないので、版番号は変わらない。あとから変えるのは `set_policy`）
//!
//! 管理者が別のアカウントの端末（標準ユーザー）では使えない（ADR 0011 の 3）。

use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};
use windows::Security::Credentials::KeyCredentialManager;
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, HANDLE, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows::Win32::System::Threading::{CreateMutexW, ReleaseMutex, WaitForSingleObject};
use windows::core::HSTRING;

use super::hello;
use super::svcctl;
use super::svcdir;
use super::sys::{
    OwnedHandle, SecurityDescriptor, current_user_sid_string, is_elevated, lookup_account_sid,
    win_err,
};
use crate::approval::{APPROVAL_KEY_NAME, ApprovalKey};
use crate::installer::{
    EnrollAction, EnrollMode, KeyState, enroll_action, enroll_mutex_name, enroll_mutex_sddl,
};
use crate::pipe::SERVICE_ACCOUNT;
use crate::policy::PolicyConfig;
use crate::svcdata::{ENROLLMENT_FILE, Enrollment, POLICY_FILE, parse_enrollment_spki};

const USAGE: &str =
    "使い方: serk-win-agent.exe enroll [--recreate] [--setup] [--policy <path>]（管理者として）";

pub fn main(args: &[String]) -> ExitCode {
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("serk-win-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

/// 同じ利用者の `enroll` を直列にする名前付き mutex の所有権。
struct EnrollLock(OwnedHandle);

impl EnrollLock {
    /// 取れなければ（ほかの `enroll` が流れている、だれかが別の DACL で先に作った）止まる。待たない
    /// （Windows Hello の確認を待っている `enroll` の後ろで、黙って待ち続けないため）。
    fn acquire(user_sid: &str) -> Result<Self, String> {
        let sd = SecurityDescriptor::from_sddl(&enroll_mutex_sddl())?;
        let sa = sd.attributes();
        let name = HSTRING::from(enroll_mutex_name(user_sid));
        // SAFETY: name と sa は呼び出しのあいだ生きている。ハンドルは OwnedHandle が閉じる
        unsafe {
            let h = match CreateMutexW(Some(&sa), false, &name) {
                Ok(h) => OwnedHandle(h),
                Err(e) if e.code() == ERROR_ACCESS_DENIED.to_hresult() => {
                    return Err(format!(
                        "登録の排他（{}）を開けません。ほかのプログラムが別の権限で作っています",
                        enroll_mutex_name(user_sid)
                    ));
                }
                Err(e) => return Err(win_err("CreateMutexW", &e)),
            };
            let w = WaitForSingleObject(h.0, 0);
            // WAIT_ABANDONED は、前の持ち主が解放せずに終わった場合。所有権は得ている
            if w == WAIT_OBJECT_0 || w == WAIT_ABANDONED {
                Ok(Self(h))
            } else if w == WAIT_TIMEOUT {
                Err("この Windows ユーザーの enroll が、ほかにも流れています。終わってから流し直してください".into())
            } else {
                Err(format!("WaitForSingleObject: {:#x}", w.0))
            }
        }
    }
}

impl Drop for EnrollLock {
    fn drop(&mut self) {
        let h: HANDLE = self.0.0;
        // SAFETY: acquire で所有権を得た mutex
        unsafe {
            let _ = ReleaseMutex(h);
        }
    }
}

fn run(args: &[String]) -> Result<(), String> {
    let mut mode = EnrollMode::default();
    let mut policy = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--recreate" => mode.recreate = true,
            "--setup" => mode.setup = true,
            "--policy" => policy = Some(it.next().ok_or("--policy には値が要ります")?.clone()),
            _ => return Err(USAGE.into()),
        }
    }
    if !is_elevated()? {
        return Err("自分のアカウントのまま、管理者として（昇格して）流してください".into());
    }
    // サービスが登録されていなければ、仮想アカウントの SID を引けない
    let service_sid = lookup_account_sid(SERVICE_ACCOUNT)
        .map_err(|e| format!("サービスが登録されていません（先にインストールしてください）: {e}"))?
        .to_string_sid()?;
    let agent = svcdir::agent_dir()?;
    if !svcdir::verify_root(&agent, &service_sid)? {
        return Err(format!(
            "{} がありません（先にインストールしてください）",
            agent.display()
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
    let sid = current_user_sid_string()?;
    let _lock = EnrollLock::acquire(&sid)?;

    // 今の登録と鍵の状態
    let dir = agent.join(&sid);
    let enrolled = match svcdir::user_dir(&agent, &sid, &service_sid)? {
        Some(d) => match svcdir::read_file(&d, ENROLLMENT_FILE, &service_sid)? {
            Some(bytes) => Some(parse_enrollment_spki(&bytes, &sid).map_err(|e| {
                format!(
                    "{}: {e}（読めない登録は書き直しません。管理者が確かめてください）",
                    dir.join(ENROLLMENT_FILE).display()
                )
            })?),
            None => None,
        },
        None => None,
    };
    let key = match hello::find_existing(APPROVAL_KEY_NAME).map_err(|e| e.message)? {
        Some(credential) => {
            KeyState::Present(hello::public_key_spki(&credential).map_err(|e| e.message)?)
        }
        None => KeyState::Absent,
    };

    let replaces_enrollment = match enroll_action(enrolled.as_deref(), &key, mode) {
        EnrollAction::AlreadyEnrolled => {
            println!("この Windows ユーザー（{sid}）は登録済みです");
            if policy_bytes.is_some() {
                println!(
                    "登録済みなので、--policy のポリシーは置いていません（変えるのは set_policy）"
                );
            }
            return Ok(());
        }
        EnrollAction::Refuse(m) => return Err(format!("{m}（{sid}）")),
        EnrollAction::Create => false,
        EnrollAction::Recreate {
            replaces_enrollment,
        } => {
            if key != KeyState::Absent {
                KeyCredentialManager::DeleteAsync(&HSTRING::from(APPROVAL_KEY_NAME))
                    .and_then(|op| op.join())
                    .map_err(|e| format!("鍵 {APPROVAL_KEY_NAME} を消せません: {e}"))?;
                println!("Windows Hello の鍵 {APPROVAL_KEY_NAME} を消しました");
            }
            replaces_enrollment
        }
    };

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
        if replaces_enrollment {
            println!(
                "登録し直しなので、--policy のポリシーは置いていません（変えるのは set_policy）"
            );
        } else {
            svcdir::write_file(&dir, POLICY_FILE, &bytes, &service_sid)?;
            println!("{} を置きました", dir.join(POLICY_FILE).display());
        }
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
        "{}（{}）。公開鍵の SHA-256: {fingerprint}",
        if replaces_enrollment {
            "登録し直しました"
        } else {
            "登録しました"
        },
        dir.join(ENROLLMENT_FILE).display()
    );
    if replaces_enrollment {
        // サービスは利用者の状態を最初の接続のときに作って持ち続けるので、起動し直して読み直させる
        match svcctl::restart_if_running() {
            Ok(true) => println!("サービスを起動し直しました"),
            Ok(false) => {}
            Err(e) => {
                return Err(format!(
                    "登録は書き直しましたが、サービスを起動し直せません（{e}）。サービス serk-agent を再起動してください"
                ));
            }
        }
    }
    Ok(())
}
