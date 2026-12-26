//! インストーラー（#44）の規則（OS に依存しない）。
//!
//! - [`virtual_account_sid`]：サービスの仮想アカウント（`NT SERVICE\<名前>`）の SID を、名前から計算する。
//!   MSI の `installer prepare` は、サービスを登録する前にデータのフォルダを作るので、`LookupAccountName`
//!   では引けない
//! - [`check_install_entries`]：`%ProgramFiles%\serk` に、インストーラーが置くもの以外が無いか
//! - [`check_installed_entries`]：MSI が置いたあと、置くものがちょうどそろっているか
//! - [`enroll_action`]：`enroll` が、登録と Windows Hello の鍵の状態から何をするか
//! - [`enroll_lock_file_name`]：同じ利用者の `enroll` を直列にするロックのファイルの名前

use sha1::{Digest, Sha1};

use crate::svcdata::INSTALL_FILES;

/// サービスの仮想アカウント（`NT SERVICE\<service>`）の SID。
///
/// `S-1-5-80-` に、大文字にしたサービスの名前の UTF-16LE の SHA-1（20 バイト）を、リトルエンディアンの
/// 32 ビットの数 5 つに分けて並べたもの（`sc.exe showsid` が出す値）。名前は ASCII だけを受け付ける
/// （大文字にする規則を Windows と合わせられる範囲に限る）。
pub fn virtual_account_sid(service: &str) -> Result<String, String> {
    if service.is_empty() || !service.is_ascii() {
        return Err(format!(
            "サービスの名前が空か、ASCII 以外を含みます（{service}）"
        ));
    }
    let mut h = Sha1::new();
    for u in service.to_ascii_uppercase().encode_utf16() {
        h.update(u.to_le_bytes());
    }
    let digest = h.finalize();
    let parts: Vec<String> = digest
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string())
        .collect();
    Ok(format!("S-1-5-80-{}", parts.join("-")))
}

/// `%ProgramFiles%\serk` の中にあるものの名前が、インストーラーの置くもの（[`INSTALL_FILES`]）だけか。
///
/// ほかのファイル（DLL など）があると、サービスや昇格したプロセスがそれを読み込むおそれがある。
/// 管理者しか置けないフォルダだが、だれが置いたかは分からないので、使わずに止まる。
pub fn check_install_entries<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let unknown: Vec<&str> = names
        .into_iter()
        .filter(|n| !INSTALL_FILES.iter().any(|f| f.eq_ignore_ascii_case(n)))
        .collect();
    if unknown.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "インストーラーが置くもの以外があります（{}）。中身を確認して、要らなければ管理者が削除してください",
            unknown.join("・")
        ))
    }
}

/// MSI がファイルを置いたあとの `%ProgramFiles%\serk` の中身が、インストーラーの置くもの（[`INSTALL_FILES`]）と
/// ちょうど同じか（`installer verify`）。足りないものも、ほかのものも断る。
pub fn check_installed_entries<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), String> {
    let names: Vec<&str> = names.into_iter().collect();
    check_install_entries(names.iter().copied())?;
    let missing: Vec<&str> = INSTALL_FILES
        .iter()
        .copied()
        .filter(|f| !names.iter().any(|n| n.eq_ignore_ascii_case(f)))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!("置いたはずの {} がありません", missing.join("・")))
    }
}

/// MSI が解決した置き場所（`[INSTALLFOLDER]`）が、`%ProgramFiles%\serk`（`expected`）と同じか。
///
/// 違えば、`installer prepare` が確かめていないフォルダに MSI がファイルを置き、サービスを登録することになる。
/// ブリッジと CLI もその場所を使わない（ADR 0011 の 2）ので、置く前に止める。
pub fn check_msi_install_dir(msi_dir: &str, expected: &str) -> Result<(), String> {
    if crate::svcpath::same_windows_path(msi_dir.trim(), expected) && !msi_dir.contains('"') {
        Ok(())
    } else {
        Err(format!(
            "置き場所（{}）が {expected} ではありません。INSTALLFOLDER は変えられません",
            msi_dir.trim()
        ))
    }
}

/// 利用者の Windows Hello の承認の鍵の状態。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyState {
    Absent,
    /// 鍵がある。公開鍵（SubjectPublicKeyInfo の DER）。
    Present(Vec<u8>),
}

/// `enroll` のオプション。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnrollMode {
    /// `--recreate`：鍵を消して作り直してよい。
    pub recreate: bool,
    /// `--setup`：インストーラーから流す。登録済みなら何もせず成功し、登録をそろえるために鍵を作り直してよい
    /// （インストーラーの昇格が、利用者の同意に当たる）。
    pub setup: bool,
}

/// `enroll` がすること。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollAction {
    /// 鍵を作って登録する（鍵も登録も無い）。
    Create,
    /// 鍵を消して作り直し、登録する。`replaces_enrollment` なら、既にある登録を書き直す
    /// （サービスを起動し直して、覚えている状態を読み直させる）。
    Recreate { replaces_enrollment: bool },
    /// 登録済みで、鍵も登録と同じ。何もしない。
    AlreadyEnrolled,
    /// 止まる（理由）。
    Refuse(String),
}

/// 登録（`enrolled`：`enrollment.json` の公開鍵。無ければ `None`）と鍵の状態から、`enroll` がすることを決める。
///
/// 既にある鍵は、昇格していないコードが作った可能性があるので、登録と同じ公開鍵でなければそのまま登録しない。
pub fn enroll_action(enrolled: Option<&[u8]>, key: &KeyState, mode: EnrollMode) -> EnrollAction {
    let may_recreate = mode.recreate || mode.setup;
    match (enrolled, key) {
        (None, KeyState::Absent) => EnrollAction::Create,
        (None, KeyState::Present(_)) if may_recreate => EnrollAction::Recreate {
            replaces_enrollment: false,
        },
        (None, KeyState::Present(_)) => EnrollAction::Refuse(
            "Windows Hello の承認の鍵が既にあります。作り直すなら --recreate を付けてください\
             （昇格していないプログラムが作った鍵かもしれないので、そのままは登録しません）"
                .into(),
        ),
        (Some(spki), KeyState::Present(current)) if spki == current.as_slice() => {
            if mode.recreate {
                EnrollAction::Recreate {
                    replaces_enrollment: true,
                }
            } else if mode.setup {
                EnrollAction::AlreadyEnrolled
            } else {
                EnrollAction::Refuse(
                    "この Windows ユーザーは既に登録してあります。鍵を作り直すなら --recreate を付けてください"
                        .into(),
                )
            }
        }
        (Some(_), _) if may_recreate => EnrollAction::Recreate {
            replaces_enrollment: true,
        },
        (Some(_), KeyState::Absent) => EnrollAction::Refuse(
            "登録はありますが、Windows Hello の承認の鍵がありません。作り直して登録し直すなら --recreate を付けてください"
                .into(),
        ),
        (Some(_), KeyState::Present(_)) => EnrollAction::Refuse(
            "Windows Hello の承認の鍵が、登録した鍵と違います。作り直して登録し直すなら --recreate を付けてください"
                .into(),
        ),
    }
}

/// 同じ利用者の `enroll` を直列にするロックのファイルの名前（`%ProgramData%\serk\agent\` に置く）。
///
/// 名前付き mutex は、`Global\` でも昇格していない利用者が先に作れる（`SeCreateGlobalPrivilege` が要るのは
/// ファイルマッピングだけ）ので使わない。管理者しか書けないフォルダのファイルを、共有なしで開いて排他にする。
pub fn enroll_lock_file_name(user_sid: &str) -> String {
    format!(".enroll-{user_sid}.lock")
}

/// 登録を書き直したあと、サービスの起動し直しが済んでいないことの印（利用者のフォルダに置く）。
///
/// 起動し直しに失敗すると、サービスは前の公開鍵を覚えたままになる。次の `enroll` は、登録と鍵が同じでも、
/// この印があれば起動し直してから成功を返す。
pub const RESTART_PENDING_FILE: &str = "restart.pending";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::svcdata::{INSTALL_EXES, SID_TRUSTED_INSTALLER};

    #[test]
    fn virtual_account_sid_matches_known_values() {
        // TrustedInstaller は、仮想アカウントの SID の既知の値
        assert_eq!(
            virtual_account_sid("TrustedInstaller").as_deref(),
            Ok(SID_TRUSTED_INSTALLER)
        );
        // 大文字と小文字は区別しない
        assert_eq!(
            virtual_account_sid("trustedinstaller"),
            virtual_account_sid("TRUSTEDINSTALLER")
        );
        let sid = virtual_account_sid("serk-agent").unwrap();
        assert!(sid.starts_with("S-1-5-80-"));
        assert_eq!(sid.split('-').count(), 3 + 1 + 5);
        assert_ne!(sid, SID_TRUSTED_INSTALLER);
        assert!(virtual_account_sid("").is_err());
        assert!(virtual_account_sid("サービス").is_err());
    }

    #[test]
    fn install_entries_accept_only_installed_files() {
        assert!(check_install_entries([]).is_ok());
        assert!(check_install_entries(INSTALL_FILES.iter().copied()).is_ok());
        assert!(check_install_entries(["SERK-WIN-AGENT.EXE"]).is_ok());
        let e = check_install_entries(["serk-win-agent.exe", "version.dll"]).unwrap_err();
        assert!(e.contains("version.dll"));
        assert!(!e.contains("serk-win-agent.exe"));
        assert!(check_install_entries([".serk-win-agent.exe.tmp-1"]).is_err());
    }

    #[test]
    fn installed_entries_must_be_exactly_the_installed_files() {
        assert!(check_installed_entries(INSTALL_FILES.iter().copied()).is_ok());
        // WebView2 のローダーか第三者ライセンスの一覧が足りなければ断る（#67）
        let e = check_installed_entries(INSTALL_EXES.iter().copied()).unwrap_err();
        assert!(
            e.contains("WebView2Loader.dll") && e.contains("THIRD-PARTY-NOTICES.txt"),
            "{e}"
        );
        assert!(
            check_installed_entries([
                "SERK-WIN-AGENT.EXE",
                "serk-wsl-bridge.exe",
                "serk-approver.exe",
                "serk-native-host.exe",
                "serk-native-host.json",
                "webview2loader.dll",
                "THIRD-PARTY-NOTICES.txt"
            ])
            .is_ok()
        );
        let e = check_installed_entries(["serk-win-agent.exe", "serk-wsl-bridge.exe"]).unwrap_err();
        assert!(e.contains("serk-approver.exe"));
        let mut extra: Vec<&str> = INSTALL_FILES.to_vec();
        extra.push("version.dll");
        assert!(check_installed_entries(extra).is_err());
        assert!(check_installed_entries([]).is_err());
    }

    #[test]
    fn msi_install_dir_must_be_program_files_serk() {
        let expected = r"C:\Program Files\serk";
        assert!(check_msi_install_dir(r"C:\Program Files\serk\", expected).is_ok());
        assert!(check_msi_install_dir(r"c:\program files\SERK", expected).is_ok());
        assert!(check_msi_install_dir(r"C:\serk\", expected).is_err());
        assert!(check_msi_install_dir(r"C:\Program Files\serk\bin\", expected).is_err());
        assert!(check_msi_install_dir("", expected).is_err());
        // 引用符の前の \ が 1 つだと、引用符が文字として残る
        assert!(check_msi_install_dir(r#"C:\Program Files\serk""#, expected).is_err());
    }

    const MANUAL: EnrollMode = EnrollMode {
        recreate: false,
        setup: false,
    };
    const RECREATE: EnrollMode = EnrollMode {
        recreate: true,
        setup: false,
    };
    const SETUP: EnrollMode = EnrollMode {
        recreate: false,
        setup: true,
    };

    fn refused(a: EnrollAction) -> bool {
        matches!(a, EnrollAction::Refuse(_))
    }

    #[test]
    fn enroll_without_enrollment() {
        for mode in [MANUAL, RECREATE, SETUP] {
            assert_eq!(
                enroll_action(None, &KeyState::Absent, mode),
                EnrollAction::Create
            );
        }
        let key = KeyState::Present(vec![1, 2, 3]);
        assert!(refused(enroll_action(None, &key, MANUAL)));
        for mode in [RECREATE, SETUP] {
            assert_eq!(
                enroll_action(None, &key, mode),
                EnrollAction::Recreate {
                    replaces_enrollment: false
                }
            );
        }
    }

    #[test]
    fn enroll_with_matching_key() {
        let spki = [1u8, 2, 3];
        let key = KeyState::Present(spki.to_vec());
        assert!(refused(enroll_action(Some(&spki), &key, MANUAL)));
        assert_eq!(
            enroll_action(Some(&spki), &key, SETUP),
            EnrollAction::AlreadyEnrolled
        );
        assert_eq!(
            enroll_action(Some(&spki), &key, RECREATE),
            EnrollAction::Recreate {
                replaces_enrollment: true
            }
        );
    }

    #[test]
    fn enroll_with_missing_or_different_key() {
        let spki = [1u8, 2, 3];
        for key in [KeyState::Absent, KeyState::Present(vec![9, 9])] {
            assert!(refused(enroll_action(Some(&spki), &key, MANUAL)));
            for mode in [RECREATE, SETUP] {
                assert_eq!(
                    enroll_action(Some(&spki), &key, mode),
                    EnrollAction::Recreate {
                        replaces_enrollment: true
                    }
                );
            }
        }
    }

    #[test]
    fn event_source_key_names_the_service() {
        use crate::pipe::SERVICE_NAME;
        use crate::svcdata::EVENT_SOURCE_KEY;
        assert_eq!(
            EVENT_SOURCE_KEY,
            format!(r"SYSTEM\CurrentControlSet\Services\EventLog\Application\{SERVICE_NAME}")
        );
    }

    #[test]
    fn enroll_lock_is_per_user() {
        assert_eq!(
            enroll_lock_file_name("S-1-5-21-1-2-3-1001"),
            ".enroll-S-1-5-21-1-2-3-1001.lock"
        );
        assert_ne!(
            enroll_lock_file_name("S-1-5-21-1"),
            enroll_lock_file_name("S-1-5-21-2")
        );
        // 利用者のフォルダの名前（SID）と重ならない
        assert!(!crate::pipe::is_valid_sid_string(&enroll_lock_file_name(
            "S-1-5-21-1"
        )));
    }
}
