//! サービスモードのデータのフォルダ（ADR 0011 の 1）の規則と、そこに置くファイルの形式（OS に依存しない）。
//!
//! ```text
//! %ProgramData%\serk\                所有者 BA、D:P(A;OICI;FA;;;<サービスの SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
//!   agent\                           同上
//!     <利用者の SID>\                 所有者はサービスの SID か BA（作った方）。DACL は上と同じ
//!       enrollment.json              SID と、承認の鍵の公開鍵（SubjectPublicKeyInfo の DER を base64）
//!       unlock-key.dpapi             マジック SERKLUK2 ＋ DPAPI の出力（サービスのアカウント、エントロピーなし）
//!       keys.json                    user モードと同じ形式（アンロック鍵で封印した鍵）
//!       key-records.json             預かった鍵の記録（アンロック鍵で封印。`keys.json` とは分ける）
//!       creator-key-states.json      署名鍵の失効一覧と状態（アンロック鍵で封印）
//!       creator-checkpoint-sources.json 確認値を届けたペアリングの控え（アンロック鍵で封印）
//!       policy.json                  user モードと同じ形式。`set_policy` で署名を確かめてから書く
//!       policy.version               policy.json の版番号（10 進の数字と改行）。無ければ 0
//! ```
//!
//! `%ProgramData%` には標準ユーザーもフォルダを作れるので、同じユーザーのコードが先に作ったフォルダを
//! そのまま使わない。各段について [`check_protected`] の規則を確かめる。

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use crate::approval::ApprovalKey;
use crate::pipe::is_valid_sid_string;

/// `%ProgramData%` の下のフォルダ。
pub const ROOT_DIR: &str = "serk";
/// その下の、エージェントのフォルダ。利用者ごとのフォルダをこの下に置く。
pub const AGENT_DIR: &str = "agent";
pub const ENROLLMENT_FILE: &str = "enrollment.json";
pub const UNLOCK_KEY_FILE: &str = "unlock-key.dpapi";
pub const SEALED_FILE: &str = "keys.json";
/// 預かった鍵の記録（ADR 0020 の「記録の守り方」）。アンロック鍵で封印し、`keys.json` とは分ける。
pub const KEY_RECORDS_FILE: &str = "key-records.json";
/// 署名鍵の失効一覧と、署名鍵 ID ごとの状態（ADR 0020 の「失効と、一覧の版の巻き戻し」）。
pub const CREATOR_KEY_STATES_FILE: &str = "creator-key-states.json";
/// 確認値を届けたペアリングの控え（ADR 0020 の「ペアリングをやり直したとき」）。
pub const CREATOR_CHECKPOINT_SOURCES_FILE: &str = "creator-checkpoint-sources.json";
/// 保存した Vault の名前（DPAPI。[`crate::vault_names`]）。
pub const VAULT_NAMES_FILE: &str = "vault-names.dpapi";
pub const POLICY_FILE: &str = "policy.json";
/// `policy.json` の版番号（ADR 0011 の 4）。`set_policy` は今の版より大きい版番号だけを受け付ける。
///
/// `set_policy` は、この版番号を先に書いてから `policy.json` を書く。間で止まっても、版番号が本文より
/// 先に進むだけで、版番号は戻らない。
pub const POLICY_VERSION_FILE: &str = "policy.version";

/// サービスモードのアンロック鍵のファイルの先頭。user モードの `SERKLUK1` と取り違えない。
pub const SERVICE_UNLOCK_KEY_MAGIC: &[u8; 8] = b"SERKLUK2";

/// SYSTEM。
pub const SID_SYSTEM: &str = "S-1-5-18";
/// Administrators。
pub const SID_ADMINISTRATORS: &str = "S-1-5-32-544";
/// TrustedInstaller（`NT SERVICE\TrustedInstaller`）。
pub const SID_TRUSTED_INSTALLER: &str =
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// 書き込みに当たる権利。これを、信頼する SID 以外に許す ACE があれば使わない。
///
/// `FILE_WRITE_DATA`（ファイルの追加）・`FILE_APPEND_DATA`（サブフォルダの追加）・`FILE_WRITE_EA`・
/// `FILE_DELETE_CHILD`・`FILE_WRITE_ATTRIBUTES`・`DELETE`・`WRITE_DAC`・`WRITE_OWNER`・`GENERIC_ALL`・
/// `GENERIC_WRITE`。
pub const WRITE_LIKE: u32 = 0x0000_0002
    | 0x0000_0004
    | 0x0000_0010
    | 0x0000_0040
    | 0x0000_0100
    | 0x0001_0000
    | 0x0004_0000
    | 0x0008_0000
    | 0x1000_0000
    | 0x4000_0000;

/// 実行ファイルを置くフォルダ（`%ProgramFiles%\serk\`）。
pub const INSTALL_DIR: &str = "serk";
/// サービスとして登録する実行ファイル。
pub const AGENT_EXE: &str = "serk-win-agent.exe";
/// `%ProgramFiles%\serk\` に置く実行ファイル（承認ヘルパーは #41）。開発用の `service install` は、これを必ず写す。
pub const INSTALL_EXES: &[&str] = &[
    AGENT_EXE,
    "serk-wsl-bridge.exe",
    "serk-approver.exe",
    crate::native_host::HOST_EXE,
];
/// 第三者ライセンスの一覧。リリースのビルドが `third-party/generate.mjs` で作り（#120）、MSI が実行ファイルと一緒に置く。
pub const THIRD_PARTY_NOTICES: &str = "THIRD-PARTY-NOTICES.txt";
/// MSI が `%ProgramFiles%\serk\` に置くもの：実行ファイル、WebView2 のローダー（承認の画面。#67）、
/// 第三者ライセンスの一覧、ブラウザ拡張のホストのマニフェスト（ADR 0014 の 6）。`installer prepare`・`verify` は、
/// ここに無いものを断る。
pub const INSTALL_FILES: &[&str] = &[
    AGENT_EXE,
    "serk-wsl-bridge.exe",
    "serk-approver.exe",
    crate::native_host::HOST_EXE,
    crate::native_host::HOST_MANIFEST,
    crate::webview::LOADER_DLL,
    THIRD_PARTY_NOTICES,
];

/// 実行ファイルを置くフォルダの SDDL（ADR 0011 の 2）。SYSTEM・Administrators・TrustedInstaller だけが
/// 書け、利用者（Authenticated Users）とサービス（`SU`）は読み取りと実行だけ。利用者が書き換えられる
/// 場所のブリッジを起動すると、差し替えたブリッジに正規の CLI が鍵を渡してしまうため。
pub fn install_dir_sddl() -> String {
    format!(
        "D:P(A;OICI;FA;;;{SID_SYSTEM})(A;OICI;FA;;;{SID_ADMINISTRATORS})(A;OICI;FA;;;{SID_TRUSTED_INSTALLER})(A;OICI;0x1200a9;;;S-1-5-11)(A;OICI;0x1200a9;;;S-1-5-6)"
    )
}

/// SYSTEM と Administrators だけが使えるフォルダの SDDL（`serk-setup.exe` が MSI を置く一時フォルダ）。
pub fn admin_only_dir_sddl() -> String {
    format!("D:P(A;OICI;FA;;;{SID_SYSTEM})(A;OICI;FA;;;{SID_ADMINISTRATORS})")
}

/// 実行ファイルを置くフォルダとその中のファイルとして使ってよいか。サービスにも書き込みを許さない
/// （[`check_protected`] の規則から、サービスの SID を信頼する SID から外したもの）。
pub fn check_install(p: &Protection) -> Result<(), String> {
    check_with(p, SID_SYSTEM, WRITE_LIKE)
}

/// イベントログのソース（Application、`serk-agent`）の登録のキー（`HKEY_LOCAL_MACHINE` の下）。
/// `EventMessageFile` に、message table を埋め込んだサービスの exe を書く。
pub const EVENT_SOURCE_KEY: &str =
    r"SYSTEM\CurrentControlSet\Services\EventLog\Application\serk-agent";

/// `service install` が登録する `ImagePath`。
pub fn service_image_path(install_dir: &str) -> String {
    format!("\"{install_dir}\\{AGENT_EXE}\" service run")
}

/// 中身を読むことに当たる権利（`FILE_READ_DATA`・`GENERIC_ALL`・`GENERIC_READ`）。秘密のファイル
/// （[`is_secret_file`]）では、これも信頼する SID 以外に許さない。
pub const READ_LIKE: u32 = 0x0000_0001 | 0x1000_0000 | 0x8000_0000;

/// 利用者に読ませないファイルか（DPAPI で守ったアンロック鍵と、それで封印した鍵）。
///
/// どちらも利用者には復号できないが、ADR 0011 の 5 は、DPAPI の暗号文に利用者が触れられないことを
/// 守りに置く。
pub fn is_secret_file(name: &str) -> bool {
    name == UNLOCK_KEY_FILE
        || name == SEALED_FILE
        || name == KEY_RECORDS_FILE
        || name == CREATOR_KEY_STATES_FILE
        || name == CREATOR_CHECKPOINT_SOURCES_FILE
        || name == VAULT_NAMES_FILE
        || ((name.starts_with("creator-") || name.starts_with("web-pairing-"))
            && name.ends_with(".dpapi"))
}

/// フォルダを作るときの SDDL（所有者は作るプロセスのもの。インストーラーは BA で作る）。
///
/// 継承を切り（`D:P`）、サービスの SID・`SY`・`BA` にだけフルアクセスを与え、中に作るファイルと
/// フォルダに継承させる（`OICI`）。
pub fn protected_dir_sddl(service_sid: &str) -> Option<String> {
    is_valid_sid_string(service_sid).then(|| {
        format!("D:P(A;OICI;FA;;;{service_sid})(A;OICI;FA;;;{SID_SYSTEM})(A;OICI;FA;;;{SID_ADMINISTRATORS})")
    })
}

/// ACE の種類。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AceKind {
    Allowed,
    Denied,
    /// 許可・拒否以外（監査、オブジェクトの ACE、条件付きの ACE など）。
    Other(u8),
}

/// DACL の 1 項目。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ace {
    pub kind: AceKind,
    pub mask: u32,
    pub sid: String,
}

/// フォルダかファイルのセキュリティの情報（Windows の層が読む）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub owner: String,
    /// `None` は NULL DACL（だれにでもフルアクセス）。
    pub dacl: Option<Vec<Ace>>,
    /// リパースポイント（ジャンクション・シンボリックリンク）か。
    pub reparse_point: bool,
    /// フォルダか。
    pub directory: bool,
}

fn trusted(sid: &str, service_sid: &str) -> bool {
    sid == service_sid
        || sid == SID_SYSTEM
        || sid == SID_ADMINISTRATORS
        || sid == SID_TRUSTED_INSTALLER
}

/// サービスのデータのフォルダ（とその中のファイル）として使ってよいかを確かめる（ADR 0011 の 1）。
///
/// - リパースポイントではない
/// - 所有者がサービスの SID・`SY`・`BA`・`TrustedInstaller` のどれか（所有者は DACL を書き換えられるため）
/// - DACL があり、それ以外の SID に書き込み・`WRITE_DAC`・`WRITE_OWNER`・削除を許す ACE が無い
/// - 許可と拒否以外の ACE が無い（中身を確かめられないため）
pub fn check_protected(p: &Protection, service_sid: &str) -> Result<(), String> {
    check_with(p, service_sid, WRITE_LIKE)
}

/// データのフォルダの各段として使ってよいか：フォルダであることと、[`check_protected`]。
///
/// 管理者が同じ名前の普通のファイルを置いていると、確かめが通っても利用者のフォルダを開けない
/// （起動したと伝えるのに、だれも使えない）ので、起動の前に断る。
pub fn check_protected_dir(p: &Protection, service_sid: &str) -> Result<(), String> {
    if !p.directory {
        return Err("フォルダではない（同じ名前の普通のファイルがある）".into());
    }
    check_protected(p, service_sid)
}

/// [`check_protected`] に加えて、信頼する SID 以外に中身の読み取りも許していないかを確かめる
/// （秘密のファイル。[`is_secret_file`]）。
pub fn check_secret(p: &Protection, service_sid: &str) -> Result<(), String> {
    check_with(p, service_sid, WRITE_LIKE | READ_LIKE)
}

fn check_with(p: &Protection, service_sid: &str, denied_rights: u32) -> Result<(), String> {
    if p.reparse_point {
        return Err("リパースポイント（ジャンクション・シンボリックリンク）になっている".into());
    }
    if !trusted(&p.owner, service_sid) {
        return Err(format!(
            "所有者がサービス・SYSTEM・Administrators・TrustedInstaller のどれでもない（{}）",
            p.owner
        ));
    }
    let Some(dacl) = &p.dacl else {
        return Err("DACL が無い（だれでも書ける）".into());
    };
    for ace in dacl {
        match ace.kind {
            AceKind::Denied => {}
            AceKind::Allowed if ace.mask & denied_rights == 0 || trusted(&ace.sid, service_sid) => {
            }
            AceKind::Allowed => {
                return Err(format!(
                    "サービス・SYSTEM・Administrators・TrustedInstaller 以外（{}）に、{}を許す ACE がある",
                    ace.sid,
                    if ace.mask & WRITE_LIKE != 0 {
                        "書き込み"
                    } else {
                        "読み取り"
                    }
                ));
            }
            AceKind::Other(t) => return Err(format!("想定していない種類の ACE がある（{t}）")),
        }
    }
    Ok(())
}

/// `enrollment.json` の中身（`serk-agent enroll` が書く。ADR 0011 の 3）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub version: u32,
    /// 承認の鍵を作った利用者の SID。
    pub sid: String,
    /// 承認の鍵の公開鍵（SubjectPublicKeyInfo の DER を base64）。
    pub public_key_spki: String,
    /// 登録した時刻（UNIX 時刻の秒）。
    pub created_at: u64,
}

/// `enrollment.json` の形の版。
pub const ENROLLMENT_VERSION: u32 = 1;

impl Enrollment {
    pub fn new(sid: &str, spki_der: &[u8], created_at: u64) -> Self {
        Self {
            version: ENROLLMENT_VERSION,
            sid: sid.to_string(),
            public_key_spki: B64.encode(spki_der),
            created_at,
        }
    }

    pub fn to_json(&self) -> Vec<u8> {
        serde_json::to_vec_pretty(self).unwrap_or_default()
    }
}

/// `enrollment.json` を読み、`expected_sid` の利用者の承認の鍵を返す。
///
/// 形が違う、別の利用者の SID が書かれている、公開鍵を読めないときは断る（`Err` の理由）。
pub fn parse_enrollment(bytes: &[u8], expected_sid: &str) -> Result<ApprovalKey, String> {
    ApprovalKey::from_spki_der(&parse_enrollment_spki(bytes, expected_sid)?)
}

/// `enrollment.json` を読み、`expected_sid` の利用者の承認の鍵の公開鍵（SubjectPublicKeyInfo の DER）を返す
/// （`enroll` が、今の Windows Hello の鍵と同じかを比べる）。確かめは [`parse_enrollment`] と同じ。
pub fn parse_enrollment_spki(bytes: &[u8], expected_sid: &str) -> Result<Vec<u8>, String> {
    let e: Enrollment =
        serde_json::from_slice(bytes).map_err(|_| format!("{ENROLLMENT_FILE} を解釈できません"))?;
    if e.version != ENROLLMENT_VERSION {
        return Err(format!(
            "{ENROLLMENT_FILE} のバージョン（{}）に対応していません",
            e.version
        ));
    }
    if e.sid != expected_sid {
        return Err(format!(
            "{ENROLLMENT_FILE} が別の利用者のものです（フォルダの SID と違います）"
        ));
    }
    let der = B64
        .decode(&e.public_key_spki)
        .map_err(|_| format!("{ENROLLMENT_FILE} の公開鍵が base64 ではありません"))?;
    ApprovalKey::from_spki_der(&der)?;
    Ok(der)
}

/// `policy.version` の中身を作る。
pub fn encode_policy_version(version: u64) -> Vec<u8> {
    format!("{version}\n").into_bytes()
}

/// `policy.version` を読む。無ければ（`None`）0。10 進の数字（末尾の改行は 1 つまで）でなければ断る
/// （読めない版番号を 0 とみなすと、版番号が戻るため）。
pub fn parse_policy_version(file: Option<&[u8]>) -> Result<u64, String> {
    let Some(bytes) = file else {
        return Ok(0);
    };
    let digits = bytes.strip_suffix(b"\n").unwrap_or(bytes);
    if digits.is_empty() || digits.len() > 20 || !digits.iter().all(u8::is_ascii_digit) {
        return Err(format!("{POLICY_VERSION_FILE} の形が違います"));
    }
    std::str::from_utf8(digits)
        .ok()
        .and_then(|d| d.parse().ok())
        .ok_or_else(|| format!("{POLICY_VERSION_FILE} の形が違います"))
}

/// サービスモードのアンロック鍵のファイルを作る（先頭にマジックを付ける）。
pub fn encode_service_unlock_key(dpapi_blob: &[u8]) -> Vec<u8> {
    let mut v = SERVICE_UNLOCK_KEY_MAGIC.to_vec();
    v.extend_from_slice(dpapi_blob);
    v
}

/// サービスモードのアンロック鍵のファイルから、DPAPI の出力を取り出す。形が違えば `None`。
pub fn decode_service_unlock_key(file: &[u8]) -> Option<&[u8]> {
    file.strip_prefix(SERVICE_UNLOCK_KEY_MAGIC.as_slice())
        .filter(|b| !b.is_empty())
}

/// サービスモードでアンロック鍵を読めないときの説明（CLI は 300 文字で切り詰める）。
///
/// バックアップから戻せば保存し直しは要らず、退避して作り直したときだけ、保存した鍵を
/// 保存し直すコマンドを案内する（このモジュールのファイルの規則）。
pub fn unlock_key_unavailable_guide(reason: &str) -> String {
    format!(
        "{reason}。フォルダ: %ProgramData%\\{ROOT_DIR}\\{AGENT_DIR}\\<SID>（利用者の SID）。\
         管理者が {UNLOCK_KEY_FILE} をバックアップから戻せば、鍵を保存し直す必要はありません。\
         戻せないときは、{UNLOCK_KEY_FILE}・{SEALED_FILE}・{KEY_RECORDS_FILE} を退避してロックを解除すると作り直します。\
         `serk agent deposit-vault <Vault ID>` か `serk unlock --rekey` で鍵を保存し直してください"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::approval::testing::{key, weak_key};

    const SVC: &str = "S-1-5-80-2735047600-3948717911-204598915-3658855189-2808498730";
    const USER: &str = "S-1-5-21-1111111111-2222222222-3333333333-1001";

    fn ace(kind: AceKind, mask: u32, sid: &str) -> Ace {
        Ace {
            kind,
            mask,
            sid: sid.into(),
        }
    }

    /// `protected_dir_sddl` で作ったフォルダに当たる情報。
    fn good() -> Protection {
        Protection {
            owner: SID_ADMINISTRATORS.into(),
            dacl: Some(vec![
                ace(AceKind::Allowed, 0x001f_01ff, SVC),
                ace(AceKind::Allowed, 0x001f_01ff, SID_SYSTEM),
                ace(AceKind::Allowed, 0x001f_01ff, SID_ADMINISTRATORS),
            ]),
            reparse_point: false,
            directory: true,
        }
    }

    #[test]
    fn install_folder_is_writable_only_by_admins() {
        let sddl = install_dir_sddl();
        assert!(sddl.starts_with("D:P"));
        assert!(sddl.contains("(A;OICI;0x1200a9;;;S-1-5-11)"));
        // 利用者とサービスの SID に書き込みは無い
        let p = Protection {
            owner: SID_ADMINISTRATORS.into(),
            dacl: Some(vec![
                ace(AceKind::Allowed, 0x001f_01ff, SID_SYSTEM),
                ace(AceKind::Allowed, 0x001f_01ff, SID_ADMINISTRATORS),
                ace(AceKind::Allowed, 0x001f_01ff, SID_TRUSTED_INSTALLER),
                ace(AceKind::Allowed, 0x0012_00a9, "S-1-5-11"),
            ]),
            reparse_point: false,
            directory: true,
        };
        assert_eq!(check_install(&p), Ok(()));
        // データのフォルダと違い、サービスの SID の書き込みも断る
        let mut with_service = p.clone();
        with_service
            .dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Allowed, 0x2, SVC));
        assert!(check_install(&with_service).is_err());
        assert_eq!(check_protected(&with_service, SVC), Ok(()));
        let mut users = p.clone();
        users
            .dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Allowed, 0x0013_01bf, "S-1-5-32-545"));
        assert!(check_install(&users).is_err());
        assert_eq!(
            service_image_path(r"C:\Program Files\serk"),
            r#""C:\Program Files\serk\serk-win-agent.exe" service run"#
        );
    }

    #[test]
    fn data_folders_must_be_folders() {
        assert_eq!(check_protected_dir(&good(), SVC), Ok(()));
        let file = Protection {
            directory: false,
            ..good()
        };
        assert!(check_protected_dir(&file, SVC).is_err());
        // ファイルとしての規則は、フォルダかどうかを見ない
        assert_eq!(check_protected(&file, SVC), Ok(()));
    }

    #[test]
    fn protected_folder_passes() {
        assert_eq!(check_protected(&good(), SVC), Ok(()));
        for owner in [SVC, SID_SYSTEM, SID_TRUSTED_INSTALLER] {
            let p = Protection {
                owner: owner.into(),
                ..good()
            };
            assert_eq!(check_protected(&p, SVC), Ok(()));
        }
        // 利用者に読み取りと実行だけを許すのは構わない（FILE_GENERIC_READ | FILE_GENERIC_EXECUTE）
        let mut p = good();
        p.dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Allowed, 0x0012_00a9, "S-1-5-32-545"));
        p.dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Denied, 0x001f_01ff, USER));
        assert_eq!(check_protected(&p, SVC), Ok(()));
    }

    #[test]
    fn folders_the_user_could_have_made_or_changed_are_refused() {
        // 利用者が所有者（DACL を書き換えられる）
        let p = Protection {
            owner: USER.into(),
            ..good()
        };
        assert!(check_protected(&p, SVC).is_err());
        // 別のサービスの SID は信頼しない
        let p = Protection {
            owner: "S-1-5-80-1-2-3-4-5".into(),
            ..good()
        };
        assert!(check_protected(&p, SVC).is_err());
        // NULL DACL
        let p = Protection {
            dacl: None,
            ..good()
        };
        assert!(check_protected(&p, SVC).is_err());
        // ジャンクション
        let p = Protection {
            reparse_point: true,
            ..good()
        };
        assert!(check_protected(&p, SVC).is_err());
        // 書き込みに当たる権利を、1 つずつ利用者・Users・Authenticated Users・CREATOR OWNER に与える
        for bit in [
            0x2u32,
            0x4,
            0x10,
            0x40,
            0x100,
            0x1_0000,
            0x4_0000,
            0x8_0000,
            0x1000_0000,
            0x4000_0000,
        ] {
            for who in [USER, "S-1-5-32-545", "S-1-5-11", "S-1-3-0", "S-1-1-0"] {
                let mut p = good();
                p.dacl
                    .as_mut()
                    .unwrap()
                    .push(ace(AceKind::Allowed, bit, who));
                assert!(check_protected(&p, SVC).is_err(), "{bit:#x} {who}");
            }
        }
        // 中身を確かめられない種類の ACE
        let mut p = good();
        p.dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Other(9), 0x1, USER));
        assert!(check_protected(&p, SVC).is_err());
    }

    #[test]
    fn secret_files_refuse_reading_by_others() {
        assert!(is_secret_file(UNLOCK_KEY_FILE));
        assert!(is_secret_file(SEALED_FILE));
        assert!(is_secret_file(KEY_RECORDS_FILE));
        assert!(is_secret_file(CREATOR_KEY_STATES_FILE));
        assert!(is_secret_file(CREATOR_CHECKPOINT_SOURCES_FILE));
        assert!(!is_secret_file(ENROLLMENT_FILE));
        assert!(!is_secret_file(POLICY_FILE));
        assert_eq!(check_secret(&good(), SVC), Ok(()));
        // Users に読み取りと実行（FILE_GENERIC_READ | FILE_GENERIC_EXECUTE）
        for mask in [0x0012_00a9u32, 0x1, 0x8000_0000, 0x1000_0000] {
            let mut p = good();
            p.dacl
                .as_mut()
                .unwrap()
                .push(ace(AceKind::Allowed, mask, "S-1-5-32-545"));
            // 秘密でないファイルなら構わない（書き込みを含む GENERIC_ALL は除く）
            assert_eq!(
                check_protected(&p, SVC).is_ok(),
                mask != 0x1000_0000,
                "{mask:#x}"
            );
            assert!(check_secret(&p, SVC).is_err(), "{mask:#x}");
        }
        // 属性だけを読む権利（FILE_READ_ATTRIBUTES | SYNCHRONIZE）は構わない
        let mut p = good();
        p.dacl
            .as_mut()
            .unwrap()
            .push(ace(AceKind::Allowed, 0x0010_0080, USER));
        assert_eq!(check_secret(&p, SVC), Ok(()));
    }

    #[test]
    fn folder_sddl_is_protected_and_inherited() {
        assert_eq!(
            protected_dir_sddl(SVC).unwrap(),
            format!("D:P(A;OICI;FA;;;{SVC})(A;OICI;FA;;;S-1-5-18)(A;OICI;FA;;;S-1-5-32-544)")
        );
        assert!(protected_dir_sddl("S-1-5-80)(A;;FA;;;WD").is_none());
    }

    #[test]
    fn enrollment_round_trips_and_is_bound_to_the_sid() {
        let e = Enrollment::new(USER, &key().spki_der(), 1_800_000_000);
        let json = e.to_json();
        assert!(parse_enrollment(&json, USER).is_ok());
        assert_eq!(
            parse_enrollment_spki(&json, USER).as_deref(),
            Ok(key().spki_der().as_slice())
        );
        assert!(parse_enrollment_spki(&json, "S-1-5-21-9").is_err());
        // 別の利用者のフォルダに写されたもの
        assert!(parse_enrollment(&json, "S-1-5-21-1-2-3-1002").is_err());
        // 版が違う・知らないフィールド・壊れた公開鍵・短い鍵
        let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        v["version"] = 2.into();
        assert!(parse_enrollment(v.to_string().as_bytes(), USER).is_err());
        let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        v["extra"] = 1.into();
        assert!(parse_enrollment(v.to_string().as_bytes(), USER).is_err());
        let mut v: serde_json::Value = serde_json::from_slice(&json).unwrap();
        v["public_key_spki"] = "!!".into();
        assert!(parse_enrollment(v.to_string().as_bytes(), USER).is_err());
        let weak = Enrollment::new(USER, &weak_key().spki_der(), 0).to_json();
        assert!(parse_enrollment(&weak, USER).is_err());
        assert!(parse_enrollment(b"{", USER).is_err());
    }

    #[test]
    fn policy_version_file_round_trips_and_refuses_anything_else() {
        assert_eq!(parse_policy_version(None), Ok(0));
        for v in [0, 1, 42, u64::MAX] {
            assert_eq!(parse_policy_version(Some(&encode_policy_version(v))), Ok(v));
        }
        assert_eq!(parse_policy_version(Some(b"7")), Ok(7));
        for bad in [
            &b""[..],
            b"\n",
            b"-1\n",
            b" 1\n",
            b"1\n\n",
            b"1.0\n",
            b"18446744073709551616\n",
            b"\xef\xbc\x91\n",
        ] {
            assert!(parse_policy_version(Some(bad)).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn unlock_key_file_has_its_own_magic() {
        let f = encode_service_unlock_key(b"blob");
        assert!(f.starts_with(b"SERKLUK2"));
        assert_eq!(decode_service_unlock_key(&f), Some(&b"blob"[..]));
        assert_eq!(decode_service_unlock_key(b"SERKLUK1\x01blob"), None);
        assert_eq!(decode_service_unlock_key(b"SERKLUK2"), None);
    }

    #[test]
    fn unlock_key_unavailable_guide_fits_cli_limit() {
        // obtain_unlock_key が渡す理由のうち、いちばん長いもの
        let reasons = [
            "アンロック鍵のファイルの形式が違います",
            "アンロック鍵を復号できません",
            "アンロック鍵の長さが違います",
            &format!("{SEALED_FILE} があるのに {UNLOCK_KEY_FILE} がありません"),
        ];
        for reason in reasons {
            let guide = unlock_key_unavailable_guide(reason);
            assert!(guide.chars().count() <= 300, "{guide}");
            assert!(guide.starts_with(reason));
            assert!(guide.contains("%ProgramData%\\serk\\agent\\<SID>"));
            assert!(guide.contains("利用者の SID"));
            assert!(guide.contains("`serk agent deposit-vault <Vault ID>`"));
            assert!(guide.contains("`serk unlock --rekey`"));
            assert!(guide.contains("バックアップから戻せば、鍵を保存し直す必要はありません"));
            assert!(guide.contains("ロックを解除すると作り直します"));
        }
    }
}
