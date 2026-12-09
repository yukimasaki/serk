//! `serk-setup.exe`：serk の Windows 常駐エージェント（サービスモード、ADR 0011）を入れる（#44）。
//!
//! 管理者の確認（UAC）を 1 回通すだけで、MSI のインストールと、利用者の承認の鍵の登録（`enroll --setup`）を
//! 続けて流し、最後にブリッジでサービスにつないで確かめる。MSI は実行ファイルに埋め込む。
//!
//! OS に依存しない規則（この層。Linux でもテストする）：
//!
//! - 入っている版と埋め込んだ版から、MSI を流すか（[`install_plan`]）
//! - `msiexec` の終了コードの読み方（[`msiexec_outcome`]）
//! - 自己確認の `ping` の応答の読み方（[`check_ping`]）
//! - 再起動で置き換える予定の実行ファイルが残っているか（[`has_pending_replacement`]）
//!
//! Windows の層は `win`。

/// 埋め込んだ MSI。
#[derive(Debug, Clone, Copy)]
pub struct Embedded {
    pub msi: &'static [u8],
    /// MSI の ProductVersion（`X.Y.Z`）。
    pub version: &'static str,
    /// MSI の SHA-256（16 進の小文字）。
    pub sha256: &'static str,
}

include!(concat!(env!("OUT_DIR"), "/embedded.rs"));

/// MSI の UpgradeCode（`installer/wix/serk.wxs` と同じ。`MsiEnumRelatedProductsW` に渡す形）。
pub const UPGRADE_CODE: &str = "{FE51C7B6-EF77-4023-BEA8-464492C7ED6D}";

/// 自己確認で、ブリッジに送る要求（サービスモードのプロトコル v2）。
pub const PING_REQUEST: &str = "{\"v\":2,\"id\":1,\"cmd\":\"ping\"}\n";

/// `X.Y.Z`（4 つ目があっても無視する。MSI は 3 つ目までで版を比べる）を数にする。
pub fn parse_version(v: &str) -> Option<[u32; 3]> {
    let mut parts = v.trim().split('.');
    let mut out = [0u32; 3];
    for slot in &mut out {
        *slot = parts.next()?.parse().ok()?;
    }
    Some(out)
}

/// MSI を流すか。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallPlan {
    /// 入っていない。
    Install,
    /// 古い版が入っている（入っている版）。
    Upgrade(String),
    /// 同じ版が入っている。MSI は流さず、登録から続ける。
    AlreadyInstalled,
    /// 新しい版が入っている（入っている版）。MSI は流さず（古い版には戻さない）、登録から続ける。
    NewerInstalled(String),
}

/// 入っている版（`installed`。入っていなければ `None`）と埋め込んだ版から、MSI を流すかを決める。
pub fn install_plan(installed: Option<&str>, ours: &str) -> Result<InstallPlan, String> {
    let ours_v =
        parse_version(ours).ok_or_else(|| format!("埋め込んだ MSI の版（{ours}）を読めません"))?;
    let Some(installed) = installed else {
        return Ok(InstallPlan::Install);
    };
    let Some(inst_v) = parse_version(installed) else {
        // 読めない版は古いとみなさない（MSI に任せると、古い版に戻すおそれがある）
        return Err(format!("入っている serk の版（{installed}）を読めません"));
    };
    Ok(match inst_v.cmp(&ours_v) {
        std::cmp::Ordering::Less => InstallPlan::Upgrade(installed.to_string()),
        std::cmp::Ordering::Equal => InstallPlan::AlreadyInstalled,
        std::cmp::Ordering::Greater => InstallPlan::NewerInstalled(installed.to_string()),
    })
}

/// `msiexec` の終了コードを読む。成功なら、再起動が要るか（`Ok(true)`）。
pub fn msiexec_outcome(code: i32) -> Result<bool, String> {
    match code {
        0 => Ok(false),
        // ERROR_SUCCESS_REBOOT_REQUIRED、ERROR_SUCCESS_REBOOT_INITIATED
        3010 | 1641 => Ok(true),
        1602 => Err("インストールが取り消されました".into()),
        1618 => Err("ほかのインストールが動いています。終わってから流し直してください".into()),
        1638 => Err("同じ製品の別の版が入っています。「アプリと機能」から serk を外してから流し直してください".into()),
        other => Err(format!("MSI が失敗しました（終了コード {other}）")),
    }
}

/// 再起動のときに置き換える予定のファイル（`PendingFileRenameOperations` の各項目）に、置き場所
/// （`install_dir`。`C:\Program Files\serk` の形）の中のものがあるか。
///
/// MSI が 3010（再起動が要る）を返したあと、再起動せずに流し直すと、MSI の版は新しくても、実行ファイルは
/// 古いまま。そのまま登録と確かめに進まないように見る。項目は `\??\C:\…` の形で、大文字と小文字を区別しない。
pub fn has_pending_replacement<'a>(
    entries: impl IntoIterator<Item = &'a str>,
    install_dir: &str,
) -> bool {
    let dir = format!("{}\\", install_dir.trim_end_matches('\\').to_lowercase());
    entries.into_iter().any(|e| {
        let e = e.trim_start_matches('!').to_lowercase();
        let e = e.strip_prefix(r"\??\").unwrap_or(&e);
        e.starts_with(&dir)
    })
}

/// 自己確認の `ping` の応答（1 行）を読む。サービスモードで、この利用者が登録済みなら `Ok`。
pub fn check_ping(line: &str) -> Result<(), String> {
    let v: serde_json::Value = serde_json::from_str(line.trim())
        .map_err(|_| format!("サービスの応答を読めません: {}", line.trim()))?;
    if v["ok"] != serde_json::Value::Bool(true) {
        return Err(format!(
            "サービスが ping に失敗を返しました: {}",
            line.trim()
        ));
    }
    let r = &v["result"];
    if r["mode"].as_str() != Some("service") {
        return Err(format!(
            "サービスモードではありません（mode: {}）",
            r["mode"]
        ));
    }
    if r["enrolled"] != serde_json::Value::Bool(true) {
        return Err("サービスは動いていますが、この Windows ユーザーは登録されていません".into());
    }
    Ok(())
}

/// Windows だけの層。
#[cfg(windows)]
#[allow(unsafe_code)]
pub mod win;

#[cfg(test)]
mod tests {
    use super::*;
    use serk_win_agent::svcdata::{AGENT_EXE, INSTALL_DIR, INSTALL_FILES};

    #[test]
    fn versions() {
        assert_eq!(parse_version("0.1.0"), Some([0, 1, 0]));
        assert_eq!(parse_version("1.2.3.4"), Some([1, 2, 3]));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.x.3"), None);
    }

    #[test]
    fn plan_from_installed_version() {
        assert_eq!(install_plan(None, "0.2.0"), Ok(InstallPlan::Install));
        assert_eq!(
            install_plan(Some("0.1.9"), "0.2.0"),
            Ok(InstallPlan::Upgrade("0.1.9".into()))
        );
        // 10 進の数で比べる（文字列なら 0.10.0 < 0.9.0 になる）
        assert_eq!(
            install_plan(Some("0.9.0"), "0.10.0"),
            Ok(InstallPlan::Upgrade("0.9.0".into()))
        );
        assert_eq!(
            install_plan(Some("0.2.0"), "0.2.0"),
            Ok(InstallPlan::AlreadyInstalled)
        );
        assert_eq!(
            install_plan(Some("0.3.0"), "0.2.0"),
            Ok(InstallPlan::NewerInstalled("0.3.0".into()))
        );
        assert!(install_plan(Some("?"), "0.2.0").is_err());
        assert!(install_plan(None, "dev").is_err());
    }

    #[test]
    fn msiexec_codes() {
        assert_eq!(msiexec_outcome(0), Ok(false));
        assert_eq!(msiexec_outcome(3010), Ok(true));
        assert_eq!(msiexec_outcome(1641), Ok(true));
        for code in [1602, 1603, 1618, 1638, -1] {
            assert!(msiexec_outcome(code).is_err(), "{code}");
        }
    }

    #[test]
    fn ping_responses() {
        let ok =
            r#"{"v":2,"id":1,"ok":true,"result":{"pong":true,"mode":"service","enrolled":true}}"#;
        assert!(check_ping(ok).is_ok());
        let not_enrolled =
            r#"{"v":2,"id":1,"ok":true,"result":{"pong":true,"mode":"service","enrolled":false}}"#;
        assert!(check_ping(not_enrolled).is_err());
        let user =
            r#"{"v":1,"id":1,"ok":true,"result":{"pong":true,"mode":"user","enrolled":true}}"#;
        assert!(check_ping(user).is_err());
        let failed = r#"{"v":2,"id":1,"ok":false,"error":{"code":"internal","message":"x"}}"#;
        assert!(check_ping(failed).is_err());
        assert!(check_ping("").is_err());
        assert!(check_ping(r#"{"ok":true,"result":{"mode":"service"}}"#).is_err());
        let req: serde_json::Value = serde_json::from_str(PING_REQUEST.trim()).unwrap();
        assert_eq!(req["v"], 2);
        assert_eq!(req["cmd"], "ping");
    }

    #[test]
    fn pending_replacements_in_the_install_dir() {
        let dir = r"C:\Program Files\serk";
        assert!(has_pending_replacement(
            [r"\??\C:\Program Files\serk\serk-win-agent.exe", ""],
            dir
        ));
        assert!(has_pending_replacement(
            [r"\??\c:\program files\SERK\serk-wsl-bridge.exe"],
            dir
        ));
        assert!(has_pending_replacement(
            [
                r"\??\C:\Program Files\serk\x.tmp",
                r"!\??\C:\Program Files\serk\serk-approver.exe"
            ],
            dir
        ));
        assert!(!has_pending_replacement(
            [r"\??\C:\Program Files\serk-other\a.exe"],
            dir
        ));
        assert!(!has_pending_replacement([r"\??\C:\Windows\Temp\x"], dir));
        assert!(!has_pending_replacement([], dir));
    }

    /// WiX のソースが、エージェントの決まり（置き場所・実行ファイル・サービスの名前とアカウント）と合っているか。
    #[test]
    fn wix_source_matches_the_agent() {
        let wxs = include_str!("../../../installer/wix/serk.wxs");
        let upgrade = UPGRADE_CODE.trim_matches(|c| c == '{' || c == '}');
        assert!(wxs.contains(&format!("UpgradeCode=\"{upgrade}\"")));
        assert!(wxs.contains(&format!(
            "<Directory Id=\"INSTALLFOLDER\" Name=\"{INSTALL_DIR}\">"
        )));
        assert!(wxs.contains("<StandardDirectory Id=\"ProgramFiles64Folder\">"));
        for f in INSTALL_FILES {
            assert!(wxs.contains(&format!("$(var.BinDir)\\{f}\"")), "{f}");
        }
        assert_eq!(
            wxs.matches("<File ").count(),
            INSTALL_FILES.len(),
            "MSI が置くファイルは INSTALL_FILES だけ（installer prepare が、ほかのファイルを断る）"
        );
        assert!(wxs.contains(&format!(
            "<Binary Id=\"PrepareExe\" SourceFile=\"$(var.BinDir)\\{AGENT_EXE}\" />"
        )));
        assert!(wxs.contains(&format!(
            "Account=\"{}\"",
            serk_win_agent::pipe::SERVICE_ACCOUNT
        )));
        assert!(wxs.contains(&format!("Name=\"{}\"", serk_win_agent::pipe::SERVICE_NAME)));
        // ブラウザ拡張のホストは HKLM にだけ登録する（ADR 0014 の 6）
        assert!(wxs.contains(&format!(
            "Key=\"SOFTWARE\\Google\\Chrome\\NativeMessagingHosts\\{}\"",
            serk_win_agent::native_host::HOST_NAME
        )));
        assert!(wxs.contains("Value=\"[#NativeHostJson]\""));
        assert!(!wxs.contains("Root=\"HKCU\""));
        assert!(wxs.contains("Arguments=\"service run\""));
        assert!(wxs.contains(
            r#"ExeCommand="installer prepare --install-dir &quot;[INSTALLFOLDER]\&quot;""#
        ));
        assert!(wxs.contains("Impersonate=\"no\""));
        assert!(wxs.contains("Before=\"CreateFolders\""));
        // 置いたあと、サービスの登録と起動の前に DACL を確かめる（InstallServices・StartServices は InstallFiles より後）
        assert!(wxs.contains(
            r#"ExeCommand="installer verify --install-dir &quot;[INSTALLFOLDER]\&quot;""#
        ));
        assert!(wxs.contains(
            r#"<Custom Action="SerkVerify" After="InstallFiles" Condition="NOT (REMOVE~=&quot;ALL&quot;)" />"#
        ));
        assert_eq!(wxs.matches("Impersonate=\"no\"").count(), 3);
        assert_eq!(wxs.matches("Return=\"check\"").count(), 2);
        assert!(wxs.contains("Schedule=\"afterInstallExecute\""));
        // フォルダの DACL を MSI で当てない（既にあるフォルダを直して使わない）
        assert!(!wxs.contains("PermissionEx"));
        assert!(!wxs.contains("<Permission"));
        // %ProgramData% を MSI の持ち物にしない
        assert!(!wxs.contains("CommonAppDataFolder"));
        // installer prepare が作った %ProgramFiles%\serk を、アンインストールでだけ、置き場所を既知のフォルダから
        // 求める installer cleanup で消す（#102）。INSTALLFOLDER を消す先にする RemoveFolder は使わない
        assert!(!wxs.contains("<RemoveFolder"));
        assert!(wxs.contains("ExeCommand=\"installer cleanup\""));
        assert!(wxs.contains(
            "<Custom Action=\"SerkCleanup\" After=\"RemoveFiles\" Condition=\"REMOVE~=&quot;ALL&quot; AND NOT UPGRADINGPRODUCTCODE\" />"
        ));
        assert_eq!(wxs.matches("Return=\"ignore\"").count(), 1);
        // アンインストールが確定したあとにだけ消す（途中で巻き戻ったときに、フォルダが無い状態で戻さない）
        let cleanup = &wxs[wxs.find("<CustomAction Id=\"SerkCleanup\"").unwrap()..];
        let cleanup = &cleanup[..cleanup.find("/>").unwrap()];
        assert!(cleanup.contains("Execute=\"commit\""));
        assert!(cleanup.contains("Impersonate=\"no\""));
    }
}
