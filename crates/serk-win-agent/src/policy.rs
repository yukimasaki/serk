//! Vault 単位の段階承認ポリシーの設定（ADR 0004 の決定 2）。
//!
//! 設定は Windows 側のファイル（既定は `%LOCALAPPDATA%\serk\agent\policy.json`）から、
//! エージェントの起動時に 1 回だけ読む。IPC からは変えられない（WSL 側の AI エージェントが
//! 高機密 Vault のポリシーを緩められないようにするため）。
//!
//! ```json
//! {
//!   "unlock_timeout_secs": 900,
//!   "max_grant_secs": 900,
//!   "unlock_method": "key_credential",
//!   "default_vault": { "require_prompt_every_time": false },
//!   "vaults": {
//!     "prod": { "require_prompt_every_time": true, "display_name": "本番", "allow_timed_grant": false }
//!   }
//! }
//! ```

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;
use thiserror::Error;

use crate::protocol::is_valid_id;

/// 解錠を保つ時間の既定（15 分）。
pub const DEFAULT_UNLOCK_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// 「N 分間許可」の上限の既定（15 分）。
pub const DEFAULT_MAX_GRANT: Duration = Duration::from_secs(15 * 60);
/// 解錠を保つ時間として設定できる上限（24 時間）。
pub const MAX_UNLOCK_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);
/// `display_name` の上限（文字数）。
pub const MAX_DISPLAY_NAME_CHARS: usize = 64;

/// 解錠のときに Windows Hello をどう使うか。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UnlockMethod {
    /// `KeyCredentialManager` の鍵で固定のチャレンジに署名させ、署名から作った値を
    /// DPAPI のエントロピーにする。署名には Windows Hello が要るので、同じユーザーの
    /// 別プロセスが DPAPI だけでアンロック鍵を取り出すことはできない。
    #[default]
    KeyCredential,
    /// `UserConsentVerifier` で本人確認してから、DPAPI だけでアンロック鍵を取り出す。
    /// `KeyCredentialManager` が使えない環境向け。
    Consent,
}

impl UnlockMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            UnlockMethod::KeyCredential => "key_credential",
            UnlockMethod::Consent => "consent",
        }
    }
}

/// 1 つの Vault のポリシー。
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPolicy {
    /// 真なら、解錠中でも操作のたびに Windows Hello の承認を求める（高機密 Vault）。
    #[serde(default)]
    pub require_prompt_every_time: bool,
    /// 承認ダイアログに出す名前。省略すると `vault_id` を出す。
    #[serde(default)]
    pub display_name: Option<String>,
    /// サービスモードで、高機密の Vault にも時間付きの許可（［N 分間承認］）を提示するか（ADR 0011 の 3）。
    ///
    /// 既定は偽で、サービスモードの高機密の Vault には今回のみの許可だけを提示する。user モードは
    /// 見ない（`max_grant_secs` の範囲で、高機密の Vault にも時間付きの許可を提示する）。
    #[serde(default)]
    pub allow_timed_grant: bool,
}

/// エージェント全体のポリシー。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    /// 解錠してからロックするまでの時間（解錠した時刻から数える）。
    pub unlock_timeout: Duration,
    /// 「N 分間許可」で認める最長の時間。0 なら「今回のみ」しか認めない。
    pub max_grant: Duration,
    pub unlock_method: UnlockMethod,
    /// `vaults` に無い Vault に当てるポリシー。
    pub default_vault: VaultPolicy,
    pub vaults: BTreeMap<String, VaultPolicy>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            unlock_timeout: DEFAULT_UNLOCK_TIMEOUT,
            max_grant: DEFAULT_MAX_GRANT,
            unlock_method: UnlockMethod::default(),
            default_vault: VaultPolicy::default(),
            vaults: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum PolicyError {
    #[error("ポリシーの JSON を解釈できません（{0}）")]
    Json(String),
    #[error("unlock_timeout_secs は 1〜{} の範囲で指定してください", MAX_UNLOCK_TIMEOUT.as_secs())]
    UnlockTimeout,
    #[error("max_grant_secs は unlock_timeout_secs 以下にしてください")]
    MaxGrant,
    #[error("vaults のキーが Vault ID の形ではありません")]
    VaultId,
    #[error("display_name は 1〜{MAX_DISPLAY_NAME_CHARS} 文字で、制御文字を含めないでください")]
    DisplayName,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyFile {
    #[serde(default)]
    unlock_timeout_secs: Option<u64>,
    #[serde(default)]
    max_grant_secs: Option<u64>,
    #[serde(default)]
    unlock_method: Option<UnlockMethod>,
    #[serde(default)]
    default_vault: Option<VaultPolicy>,
    #[serde(default)]
    vaults: BTreeMap<String, VaultPolicy>,
}

fn check_display_name(p: &VaultPolicy) -> Result<(), PolicyError> {
    match &p.display_name {
        Some(n)
            if n.is_empty()
                || n.chars().count() > MAX_DISPLAY_NAME_CHARS
                || n.chars().any(char::is_control) =>
        {
            Err(PolicyError::DisplayName)
        }
        _ => Ok(()),
    }
}

impl PolicyConfig {
    /// ポリシーのファイルの中身を解釈して検査する。
    pub fn from_json(bytes: &[u8]) -> Result<Self, PolicyError> {
        let f: PolicyFile = serde_json::from_slice(bytes)
            .map_err(|e| PolicyError::Json(format!("{} 行 {} 列", e.line(), e.column())))?;
        let unlock_timeout = f
            .unlock_timeout_secs
            .map_or(DEFAULT_UNLOCK_TIMEOUT, Duration::from_secs);
        if unlock_timeout.is_zero() || unlock_timeout > MAX_UNLOCK_TIMEOUT {
            return Err(PolicyError::UnlockTimeout);
        }
        let max_grant = f
            .max_grant_secs
            .map_or(DEFAULT_MAX_GRANT.min(unlock_timeout), Duration::from_secs);
        if max_grant > unlock_timeout {
            return Err(PolicyError::MaxGrant);
        }
        let default_vault = f.default_vault.unwrap_or_default();
        check_display_name(&default_vault)?;
        for (id, p) in &f.vaults {
            if !is_valid_id(id) {
                return Err(PolicyError::VaultId);
            }
            check_display_name(p)?;
        }
        Ok(Self {
            unlock_timeout,
            max_grant,
            unlock_method: f.unlock_method.unwrap_or_default(),
            default_vault,
            vaults: f.vaults,
        })
    }

    /// ポリシーの MAC が無い・合わないときに使う、安全側のポリシー。
    ///
    /// 全 Vault を都度承認にし、時間付き許可を認めず、解錠の時間は既定値を超えない。
    /// ファイルの `display_name` は信用できないので使わない。`unlock_method` だけはファイルに従う
    /// （解錠の前に要るため。変えられると、アンロック鍵を取り出せず解錠に失敗する）。
    pub fn safe_fallback(&self) -> Self {
        Self {
            unlock_timeout: self.unlock_timeout.min(DEFAULT_UNLOCK_TIMEOUT),
            max_grant: Duration::ZERO,
            unlock_method: self.unlock_method,
            default_vault: VaultPolicy {
                require_prompt_every_time: true,
                display_name: None,
                allow_timed_grant: false,
            },
            vaults: BTreeMap::new(),
        }
    }

    /// Vault のポリシー。設定に無ければ `default_vault`。
    pub fn vault(&self, vault_id: &str) -> &VaultPolicy {
        self.vaults.get(vault_id).unwrap_or(&self.default_vault)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_object_gives_defaults() {
        let p = PolicyConfig::from_json(b"{}").unwrap();
        assert_eq!(p, PolicyConfig::default());
        assert_eq!(p.unlock_timeout, Duration::from_secs(900));
        assert_eq!(p.unlock_method, UnlockMethod::KeyCredential);
        assert!(!p.vault("anything").require_prompt_every_time);
    }

    #[test]
    fn parses_vault_policies() {
        let p = PolicyConfig::from_json(
            r#"{"unlock_timeout_secs":600,"max_grant_secs":120,"unlock_method":"consent",
                "vaults":{"prod":{"require_prompt_every_time":true,"display_name":"本番"}}}"#
                .as_bytes(),
        )
        .unwrap();
        assert_eq!(p.unlock_timeout, Duration::from_secs(600));
        assert_eq!(p.max_grant, Duration::from_secs(120));
        assert_eq!(p.unlock_method, UnlockMethod::Consent);
        assert!(p.vault("prod").require_prompt_every_time);
        assert_eq!(p.vault("prod").display_name.as_deref(), Some("本番"));
        assert!(!p.vault("dev").require_prompt_every_time);
    }

    #[test]
    fn allow_timed_grant_is_off_unless_set_per_vault() {
        let p = PolicyConfig::from_json(
            br#"{"default_vault":{"require_prompt_every_time":true},
                "vaults":{"prod":{"require_prompt_every_time":true,"allow_timed_grant":true},
                          "stg":{"require_prompt_every_time":true}}}"#,
        )
        .unwrap();
        assert!(p.vault("prod").allow_timed_grant);
        assert!(!p.vault("stg").allow_timed_grant);
        assert!(!p.vault("other").allow_timed_grant);
        assert!(!p.safe_fallback().vault("prod").allow_timed_grant);
    }

    #[test]
    fn default_vault_can_require_prompt() {
        let p = PolicyConfig::from_json(br#"{"default_vault":{"require_prompt_every_time":true}}"#)
            .unwrap();
        assert!(p.vault("unknown").require_prompt_every_time);
    }

    #[test]
    fn max_grant_defaults_to_at_most_unlock_timeout() {
        let p = PolicyConfig::from_json(br#"{"unlock_timeout_secs":60}"#).unwrap();
        assert_eq!(p.max_grant, Duration::from_secs(60));
    }

    #[test]
    fn rejects_invalid_values() {
        for (json, want) in [
            (
                &br#"{"unlock_timeout_secs":0}"#[..],
                PolicyError::UnlockTimeout,
            ),
            (
                br#"{"unlock_timeout_secs":86401}"#,
                PolicyError::UnlockTimeout,
            ),
            (
                br#"{"unlock_timeout_secs":60,"max_grant_secs":61}"#,
                PolicyError::MaxGrant,
            ),
            (br#"{"vaults":{"a b":{}}}"#, PolicyError::VaultId),
            (
                br#"{"vaults":{"p":{"display_name":"x\ny"}}}"#,
                PolicyError::DisplayName,
            ),
        ] {
            assert_eq!(PolicyConfig::from_json(json).unwrap_err(), want);
        }
        assert!(matches!(
            PolicyConfig::from_json(br#"{"unknown_field":1}"#),
            Err(PolicyError::Json(_))
        ));
        assert!(matches!(
            PolicyConfig::from_json(br#"{"vaults":{"p":{"require_prompt":true}}}"#),
            Err(PolicyError::Json(_))
        ));
    }

    #[test]
    fn safe_fallback_requires_prompt_everywhere() {
        let p = PolicyConfig::from_json(
            br#"{"unlock_timeout_secs":86400,"max_grant_secs":600,"vaults":{"dev":{}}}"#,
        )
        .unwrap();
        let s = p.safe_fallback();
        assert!(s.vault("dev").require_prompt_every_time);
        assert!(s.vault("other").require_prompt_every_time);
        assert_eq!(s.max_grant, Duration::ZERO);
        assert_eq!(s.unlock_timeout, DEFAULT_UNLOCK_TIMEOUT);
    }
}
