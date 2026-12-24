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

use super::hello;
use super::svcctl;
use super::svcdir;
use super::sys::{current_user_sid_string, is_elevated, lookup_account_sid};
use crate::approval::{APPROVAL_KEY_NAME, ApprovalKey};
use crate::installer::{
    EnrollAction, EnrollMode, KeyState, RESTART_PENDING_FILE, enroll_action, enroll_lock_file_name,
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

fn run(args: &[String]) -> Result<(), String> {
    let mut mode = EnrollMode::default();
    let mut policy = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--recreate" => mode.recreate = true,
            "--setup" => mode.setup = true,
            "--policy" => policy = Some(it.next().ok_or("--policy には値が必要です")?.clone()),
            _ => return Err(USAGE.into()),
        }
    }
    if !is_elevated()? {
        return Err("自分のアカウントのまま、管理者として（昇格して）実行してください".into());
    }
    // 登録されているかは SCM で確かめる（仮想アカウントの名前は、サービスを消したあとも引けることがある）
    if !svcctl::is_registered()? {
        return Err("サービスが登録されていません（先にインストールしてください）".into());
    }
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
    // 確かめから enrollment.json を書くまでを、利用者ごとに 1 つずつにする（並べて流すと、片方の登録の
    // あとに、もう片方が鍵を作り直せるため）。待たずに止まる（Windows Hello を待っている enroll の後ろで、
    // 黙って待ち続けないため）
    let Some(_lock) = svcdir::lock_file(&agent, &enroll_lock_file_name(&sid))? else {
        return Err(
            "この Windows ユーザーの enroll が、ほかにも実行されています。終わってから再実行してください".into(),
        );
    };

    // 今の登録と鍵の状態
    let dir = agent.join(&sid);
    let enrolled = match svcdir::user_dir(&agent, &sid, &service_sid)? {
        Some(d) => match svcdir::read_file(&d, ENROLLMENT_FILE, &service_sid)? {
            Some(bytes) => Some(parse_enrollment_spki(&bytes, &sid).map_err(|e| {
                format!(
                    "{}: {e}（読めない登録は書き直しません。管理者が確認してください）",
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

    // 前の登録し直しで、サービスの起動し直しが済んでいなければ、ここで済ませる（登録と鍵がそろっていれば、
    // ほかに何もしない --setup も、成功を返す前にサービスに新しい鍵を読ませる）
    if matches!((&enrolled, &key), (Some(e), KeyState::Present(k)) if e == k)
        && svcdir::read_file(&dir, RESTART_PENDING_FILE, &service_sid)?.is_some()
    {
        restart_service(&dir, true)?;
    }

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
        EnrollAction::Create => None,
        EnrollAction::Recreate {
            replaces_enrollment,
        } => Some(replaces_enrollment),
    };
    let recreate = replaces_enrollment.is_some();
    let replaces_enrollment = replaces_enrollment.unwrap_or(false);

    println!("Windows Hello で、承認の鍵 {APPROVAL_KEY_NAME} を作ります");
    let credential = if recreate {
        // 消してから作ると、取り消したときに登録した鍵が無くなるので、置き換えで作る
        hello::create_replacing(&sid, APPROVAL_KEY_NAME).map_err(|e| e.message)?
    } else {
        let (credential, created) =
            hello::open_or_create(&sid, APPROVAL_KEY_NAME, None).map_err(|e| e.message)?;
        if !created {
            return Err(format!(
                "鍵 {APPROVAL_KEY_NAME} を作る前に、ほかのプログラムが作りました。もう一度 --recreate を付けて実行してください"
            ));
        }
        credential
    };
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
    if replaces_enrollment {
        // 起動し直しが済むまでの印。失敗しても、次の enroll（--setup を含む）が起動し直す
        svcdir::write_file(&dir, RESTART_PENDING_FILE, b"", &service_sid)?;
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
        restart_service(&dir, false)?;
    }
    Ok(())
}

/// サービスを起動し直し、覚えている利用者の状態を読み直させてから、起動し直しの印を消す。
/// サービスは利用者の状態を最初の接続のときに `enrollment.json` から作り、持ち続けるため。
///
/// `pending`：前の起動し直しが済んでいない（印が残っていた）。止まっていれば、起動し直しの途中で
/// 止まったままになったものとみなして起動する。そうでなければ、止まっているサービスは次の起動で読むので、
/// 印を消すだけにする（管理者が止めていたサービスを起動しない）。
fn restart_service(dir: &std::path::Path, pending: bool) -> Result<(), String> {
    match svcctl::restart(pending) {
        Ok(true) => println!("サービスを起動し直しました"),
        Ok(false) => {}
        Err(e) => {
            return Err(format!(
                "登録は書き直しましたが、サービスを起動し直せません（{e}）。もう一度 enroll を流すか、サービス serk-agent を再起動してください"
            ));
        }
    }
    svcdir::remove_file(dir, RESTART_PENDING_FILE)
}
