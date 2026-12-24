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

use serde::{Deserialize, Serialize};
use serk_core::local_transfer::ServerAccount;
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
/// 拡張に出す許可（Vault と相手の組）の数の上限。サーバの拡張用のセッションの範囲の上限（1〜100 件）と同じ。
pub const MAX_EXTENSION_VAULTS: usize = 100;

/// 解錠のときに Windows Hello をどう使うか。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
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
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VaultPolicy {
    /// 真なら、解錠中でも操作のたびに Windows Hello の承認を求める（高機密 Vault）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_prompt_every_time: bool,
    /// 承認ダイアログに出す名前。省略すると `vault_id` を出す。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    /// サービスモードで、高機密の Vault にも時間付きの許可（［N 分間承認］）を提示するか（ADR 0011 の 3）。
    ///
    /// 既定は偽で、サービスモードの高機密の Vault には今回のみの許可だけを提示する。user モードは
    /// 見ない（`max_grant_secs` の範囲で、高機密の Vault にも時間付きの許可を提示する）。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_timed_grant: bool,
    /// サービスモードで、この Vault の鍵をブラウザ拡張に渡してよい相手（ADR 0014 の 6・9-3）。
    ///
    /// 既定は空。高機密の Vault（`require_prompt_every_time`）では、あっても渡さない。`default_vault` には
    /// 書けない（拡張に出す Vault は、ID で 1 つずつ書く）。user モードは見ない（拡張につながない）。
    #[serde(
        default,
        with = "extension_accounts",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub extension_accounts: Vec<ServerAccount>,
    /// 相手を持たない前の形の許可。読めるが、許可として数えない（#368）。読めなくすると、ほかの設定まで
    /// 使えなくなるので残す。
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub expose_to_extension: bool,
}

/// `extension_accounts` の JSON の形（`[{"origin": …, "account_id": …}]`）。
mod extension_accounts {
    use super::{Deserialize, Serialize, ServerAccount};
    use serde::{Deserializer, Serializer, de::Error as _};

    #[derive(Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    struct Entry {
        origin: String,
        account_id: String,
    }

    pub fn serialize<S: Serializer>(accounts: &[ServerAccount], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(accounts.iter().map(|a| Entry {
            origin: a.origin().to_owned(),
            account_id: a.account_id().to_owned(),
        }))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<ServerAccount>, D::Error> {
        let mut accounts = Vec::new();
        for entry in Vec::<Entry>::deserialize(d)? {
            let account = ServerAccount::from_origin(&entry.origin, &entry.account_id)
                .map_err(|_| D::Error::custom("invalid extension account"))?;
            if !accounts.contains(&account) {
                accounts.push(account);
            }
        }
        Ok(accounts)
    }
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
    #[error(
        "default_vault に extension_accounts は書けません（拡張機能で使う Vault は vaults に ID で書いてください）"
    )]
    DefaultExtension,
    #[error(
        "拡張機能で使う Vault（extension_accounts）は、相手ごとに数えて {MAX_EXTENSION_VAULTS} 件までです"
    )]
    TooManyExtensionVaults,
}

#[derive(Deserialize, Serialize)]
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
        if default_vault.expose_to_extension || !default_vault.extension_accounts.is_empty() {
            return Err(PolicyError::DefaultExtension);
        }
        for (id, p) in &f.vaults {
            if !is_valid_id(id) {
                return Err(PolicyError::VaultId);
            }
            check_display_name(p)?;
        }
        let config = Self {
            unlock_timeout,
            max_grant,
            unlock_method: f.unlock_method.unwrap_or_default(),
            default_vault,
            vaults: f.vaults,
        };
        if config.extension_permissions().count() > MAX_EXTENSION_VAULTS {
            return Err(PolicyError::TooManyExtensionVaults);
        }
        Ok(config)
    }

    /// サービスで変更した有効設定を、起動時にも読めるポリシーの形式にする。
    pub fn to_json(&self) -> serde_json::Result<Vec<u8>> {
        serde_json::to_vec(&PolicyFile {
            unlock_timeout_secs: Some(self.unlock_timeout.as_secs()),
            max_grant_secs: Some(self.max_grant.as_secs()),
            unlock_method: Some(self.unlock_method),
            default_vault: Some(self.default_vault.clone()),
            vaults: self.vaults.clone(),
        })
    }

    /// ブラウザ拡張に鍵を渡してよい Vault と相手の組（高機密の Vault を除く）。Vault の ID の順に並ぶ。
    pub fn extension_permissions(&self) -> impl Iterator<Item = (&str, &ServerAccount)> {
        self.vaults
            .iter()
            .filter(|(_, p)| !p.require_prompt_every_time)
            .flat_map(|(id, p)| p.extension_accounts.iter().map(|a| (id.as_str(), a)))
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
                extension_accounts: Vec::new(),
                expose_to_extension: false,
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

    fn account(origin: &str) -> serde_json::Value {
        serde_json::json!({"origin": origin, "account_id": "AQEBAQEBAQEBAQEBAQEBAQ"})
    }

    fn parse(policy: serde_json::Value) -> Result<PolicyConfig, PolicyError> {
        PolicyConfig::from_json(&serde_json::to_vec(&policy).unwrap())
    }

    #[test]
    fn extension_permissions_are_pairs_and_never_sensitive() {
        let (a, b) = (
            account("https://a.example.com"),
            account("https://b.example.com"),
        );
        let policy = parse(serde_json::json!({"vaults": {
            "web": {"extension_accounts": [a, b, a]},
            "prod": {"require_prompt_every_time": true, "extension_accounts": [a]},
            "former": {"expose_to_extension": true, "display_name": "前の形"},
            "dev": {},
        }}))
        .unwrap();
        let pairs = |p: &PolicyConfig| -> Vec<(String, String)> {
            p.extension_permissions()
                .map(|(id, a)| (id.to_owned(), a.origin().to_owned()))
                .collect()
        };
        let want = ["https://a.example.com", "https://b.example.com"]
            .map(|origin| ("web".to_owned(), origin.to_owned()));
        assert_eq!(pairs(&policy), want);
        // 前の形は残るが数えない
        let saved = PolicyConfig::from_json(&policy.to_json().unwrap()).unwrap();
        assert_eq!(saved, policy);
        assert!(saved.vault("former").expose_to_extension);
        assert_eq!(pairs(&policy.safe_fallback()), []);
    }

    #[test]
    fn extension_accounts_must_be_valid_and_bounded() {
        for bad in [
            serde_json::json!({"origin": "https://a.example.com/", "account_id": "AQEBAQEBAQEBAQEBAQEBAQ"}),
            serde_json::json!({"origin": "http://a.example.com", "account_id": "AQEBAQEBAQEBAQEBAQEBAQ"}),
            serde_json::json!({"origin": "https://a.example.com", "account_id": "me"}),
            serde_json::json!({"origin": "https://a.example.com"}),
        ] {
            let policy = serde_json::json!({"vaults": {"web": {"extension_accounts": [bad]}}});
            assert!(matches!(parse(policy), Err(PolicyError::Json(_))), "{bad}");
        }
        for default in [
            serde_json::json!({"extension_accounts": [account("https://a.example.com")]}),
            serde_json::json!({"expose_to_extension": true}),
        ] {
            assert_eq!(
                parse(serde_json::json!({ "default_vault": default })),
                Err(PolicyError::DefaultExtension)
            );
        }
        // 上限は、Vault の数ではなく相手との組の数で数える
        let accounts = |n: usize| -> Vec<_> {
            (0..n)
                .map(|i| account(&format!("https://s{i}.example.com")))
                .collect()
        };
        let web =
            |n| parse(serde_json::json!({"vaults": {"web": {"extension_accounts": accounts(n)}}}));
        assert!(web(MAX_EXTENSION_VAULTS).is_ok());
        assert_eq!(
            web(MAX_EXTENSION_VAULTS + 1),
            Err(PolicyError::TooManyExtensionVaults)
        );
    }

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
