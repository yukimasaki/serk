//! サービスモードのデータのフォルダ（ADR 0011 の 1）の規則と、そこに置くファイルの形式（OS に依存しない）。
//!
//! ```text
//! %ProgramData%\serk\                所有者 BA、D:P(A;OICI;FA;;;<サービスの SID>)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)
//!   agent\                           同上
//!     <利用者の SID>\                 所有者はサービスの SID か BA（作った方）。DACL は上と同じ
//!       enrollment.json              SID と、承認の鍵の公開鍵（SubjectPublicKeyInfo の DER を base64）
//!       unlock-key.dpapi             マジック SERKLUK2 ＋ DPAPI の出力（サービスのアカウント、エントロピーなし）
//!       keys.json                    user モードと同じ形式（アンロック鍵で封印した鍵）
//!       policy.json                  user モードと同じ形式。#43 まではだれも書かない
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
pub const POLICY_FILE: &str = "policy.json";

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
            AceKind::Allowed if ace.mask & WRITE_LIKE == 0 || trusted(&ace.sid, service_sid) => {}
            AceKind::Allowed => {
                return Err(format!(
                    "サービス・SYSTEM・Administrators・TrustedInstaller 以外（{}）に書き込みを許す ACE がある",
                    ace.sid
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
    let e: Enrollment =
        serde_json::from_slice(bytes).map_err(|_| format!("{ENROLLMENT_FILE} を解釈できません"))?;
    if e.version != ENROLLMENT_VERSION {
        return Err(format!(
            "{ENROLLMENT_FILE} の版（{}）に対応していません",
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
    ApprovalKey::from_spki_der(&der)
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
        }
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
    fn unlock_key_file_has_its_own_magic() {
        let f = encode_service_unlock_key(b"blob");
        assert!(f.starts_with(b"SERKLUK2"));
        assert_eq!(decode_service_unlock_key(&f), Some(&b"blob"[..]));
        assert_eq!(decode_service_unlock_key(b"SERKLUK1\x01blob"), None);
        assert_eq!(decode_service_unlock_key(b"SERKLUK2"), None);
    }
}
