//! `serk.toml` のパーサ（ADR 0010）。
//!
//! 参照の省略記法 `<item>/<field>` は `default_vault` の Vault を指す。
//! `serk://...` で書いた参照は `default_vault` 以外の Vault を指してもよい。
//! エラーには、ファイルに書かれた値（値の欄に誤って貼られた秘密を含みうる）を含めない。

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use serde::Deserialize;

use crate::uri::{SCHEME, SecretRef, Segment, UriError, validate_segment};

/// 対応する `schema` の値。
pub const SCHEMA: i64 = 1;

/// 書き出すファイルの権限の既定値。
pub const DEFAULT_MODE: u32 = 0o600;

#[derive(Debug, thiserror::Error)]
pub enum ManifestError {
    #[error("マニフェスト {path} を読めません")]
    Read {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("マニフェストの解析に失敗しました（{line} 行目）: {message}")]
    Syntax { line: usize, message: String },
    #[error("`schema = {SCHEMA}` を指定してください（ほかの値には対応していません）")]
    Schema,
    #[error("`default_vault` が不正です: {0}")]
    DefaultVault(UriError),
    #[error("`targets` を 1 つ以上定義してください")]
    NoTargets,
    #[error("ターゲット名に使えるのは英数字・`-`・`_` だけです")]
    TargetName,
    #[error("ターゲット `{target}`: {reason}")]
    Target {
        target: String,
        reason: &'static str,
    },
    #[error("ターゲット `{target}`: 変数名は `[A-Za-z_][A-Za-z0-9_]*` の形にしてください")]
    VarName { target: String },
    #[error("ターゲット `{target}` の変数 `{var}`: {source}")]
    Reference {
        target: String,
        var: String,
        #[source]
        source: UriError,
    },
    #[error(
        "ターゲット `{target}` の変数 `{var}`: 省略記法 `<item>/<field>` には `default_vault` が必要です"
    )]
    NoDefaultVault { target: String, var: String },
}

/// 出力の書式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Format {
    Dotenv,
    Json,
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Dotenv => "dotenv",
            Self::Json => "json",
        })
    }
}

/// 配布先。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Destination {
    /// ファイルへ書き出す。
    File {
        /// マニフェストのディレクトリを基準に解決したパス。
        path: PathBuf,
        mode: u32,
    },
    /// 外部コマンドの標準入力へ渡す。
    Command {
        argv: Vec<String>,
        /// コマンドを実行するディレクトリ（マニフェストのディレクトリ）。
        cwd: PathBuf,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VarSpec {
    pub reference: SecretRef,
    pub required: bool,
    pub protect_overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub format: Format,
    pub destination: Destination,
    pub vars: BTreeMap<String, VarSpec>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub default_vault: Option<String>,
    pub targets: BTreeMap<String, Target>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    #[serde(rename = "schema")]
    _schema: i64,
    default_vault: Option<String>,
    targets: BTreeMap<String, RawTarget>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTarget {
    format: Format,
    output: Option<String>,
    mode: Option<String>,
    pipe_to: Option<Vec<String>>,
    vars: BTreeMap<String, RawVar>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawVar {
    #[serde(rename = "ref")]
    reference: String,
    /// 書かなければ必須（欠けを見落とさない側に倒す）。
    #[serde(default = "default_required")]
    required: bool,
    #[serde(default)]
    protect_overwrite: bool,
}

fn default_required() -> bool {
    true
}

impl Manifest {
    /// ファイルから読み込む。相対パスはファイルのあるディレクトリを基準にする。
    pub fn load(path: &Path) -> Result<Self, ManifestError> {
        let text = std::fs::read_to_string(path).map_err(|source| ManifestError::Read {
            path: path.to_owned(),
            source,
        })?;
        let base_dir = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            _ => Path::new("."),
        };
        Self::parse(&text, base_dir)
    }

    /// 文字列から読み込む。
    pub fn parse(text: &str, base_dir: &Path) -> Result<Self, ManifestError> {
        // 未知の項目より先に schema の不一致を報告する。
        let table: toml::Table = toml::from_str(text).map_err(|e| syntax_error(text, &e))?;
        if table.get("schema").and_then(toml::Value::as_integer) != Some(SCHEMA) {
            return Err(ManifestError::Schema);
        }
        let raw: RawManifest = toml::from_str(text).map_err(|e| syntax_error(text, &e))?;

        if let Some(vault) = &raw.default_vault {
            validate_segment(Segment::Vault, vault).map_err(ManifestError::DefaultVault)?;
        }
        if raw.targets.is_empty() {
            return Err(ManifestError::NoTargets);
        }
        let mut targets = BTreeMap::new();
        for (name, target) in raw.targets {
            let valid = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_');
            if name.is_empty() || !name.chars().all(valid) {
                return Err(ManifestError::TargetName);
            }
            let target = build_target(&name, target, raw.default_vault.as_deref(), base_dir)?;
            targets.insert(name, target);
        }
        Ok(Self {
            default_vault: raw.default_vault,
            targets,
        })
    }
}

/// 環境変数名として使える名前かどうか。
pub fn is_var_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn build_target(
    name: &str,
    raw: RawTarget,
    default_vault: Option<&str>,
    base_dir: &Path,
) -> Result<Target, ManifestError> {
    let invalid = |reason| ManifestError::Target {
        target: name.to_owned(),
        reason,
    };
    let destination = match (raw.output, raw.pipe_to) {
        (Some(output), None) => {
            if output.is_empty() {
                return Err(invalid("`output` が空です"));
            }
            let mode = match raw.mode.as_deref() {
                None => DEFAULT_MODE,
                Some(mode) => parse_mode(mode)
                    .ok_or_else(|| invalid("`mode` は \"0600\" か \"0400\" にしてください"))?,
            };
            Destination::File {
                path: base_dir.join(output),
                mode,
            }
        }
        (None, Some(argv)) => {
            if raw.mode.is_some() {
                return Err(invalid("`mode` は `output` と一緒に指定してください"));
            }
            if argv.first().is_none_or(String::is_empty) {
                return Err(invalid("`pipe_to` にコマンドを指定してください"));
            }
            Destination::Command {
                argv,
                cwd: base_dir.to_owned(),
            }
        }
        _ => {
            return Err(invalid(
                "`output` か `pipe_to` の片方だけを指定してください",
            ));
        }
    };

    if raw.vars.is_empty() {
        return Err(invalid("`vars` を 1 つ以上定義してください"));
    }
    let mut vars = BTreeMap::new();
    for (var, spec) in raw.vars {
        if !is_var_name(&var) {
            return Err(ManifestError::VarName {
                target: name.to_owned(),
            });
        }
        let reference = if spec.reference.starts_with(SCHEME) || spec.reference.contains("://") {
            spec.reference.parse()
        } else {
            match spec.reference.split_once('/') {
                Some((item, field)) if !field.contains('/') => {
                    let vault = default_vault.ok_or_else(|| ManifestError::NoDefaultVault {
                        target: name.to_owned(),
                        var: var.clone(),
                    })?;
                    SecretRef::new(vault, item, field)
                }
                _ => Err(UriError::SegmentCount),
            }
        }
        .map_err(|source| ManifestError::Reference {
            target: name.to_owned(),
            var: var.clone(),
            source,
        })?;
        vars.insert(
            var,
            VarSpec {
                reference,
                required: spec.required,
                protect_overwrite: spec.protect_overwrite,
            },
        );
    }
    Ok(Target {
        format: raw.format,
        destination,
        vars,
    })
}

/// 所有者以外に権限を与える指定は受け付けない。
fn parse_mode(mode: &str) -> Option<u32> {
    match mode {
        "0600" | "600" => Some(0o600),
        "0400" | "400" => Some(0o400),
        _ => None,
    }
}

fn syntax_error(text: &str, error: &toml::de::Error) -> ManifestError {
    let offset = error.span().map_or(0, |span| span.start);
    let line = 1 + text
        .as_bytes()
        .iter()
        .take(offset)
        .filter(|&&b| b == b'\n')
        .count();
    ManifestError::Syntax {
        line,
        message: redact(error.message()),
    }
}

/// toml / serde のメッセージのうち、ファイルに書かれた値を含みうる部分を落とす。
fn redact(message: &str) -> String {
    if message.starts_with("unknown field") || message.starts_with("missing field") {
        return message.to_owned();
    }
    let echoes_value = ["invalid type", "invalid value", "unknown variant"]
        .iter()
        .any(|prefix| message.starts_with(prefix));
    if echoes_value {
        return match message.rfind(", expected ") {
            Some(at) => format!("値の型か内容が違います{}", &message[at..]),
            None => "値の型か内容が違います".to_owned(),
        };
    }
    if message.contains('"') {
        return "TOML の書き方に誤りがあります".to_owned();
    }
    message.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ADR 0010 の例そのまま。
    const EXAMPLE: &str = r#"
schema = 1
default_vault = "myapp"

[targets.local]
format = "dotenv"
output = ".env.local"
mode = "0600"

[targets.local.vars]
DATABASE_URL = { ref = "serk://myapp/local/DATABASE_URL", required = true }
GEMINI_API_KEY = { ref = "serk://myapp/production/GEMINI_API_KEY", required = true }
OPTIONAL_FLAG = { ref = "serk://myapp/local/OPTIONAL_FLAG", required = false }

[targets.production]
format = "json"
# 外部コマンドへ標準入力で渡す例（コマンド引数や一時ファイルに値を出さない）
pipe_to = ["wrangler", "secret", "bulk"]

[targets.production.vars]
ACCOUNT_HASH_KEY = { ref = "serk://myapp/production/ACCOUNT_HASH_KEY", required = true, protect_overwrite = true }
"#;

    fn parse(text: &str) -> Result<Manifest, ManifestError> {
        Manifest::parse(text, Path::new("/project"))
    }

    fn minimal(target_body: &str, var: &str) -> String {
        format!(
            "schema = 1\ndefault_vault = \"v\"\n[targets.t]\n{target_body}\n[targets.t.vars]\n{var}\n"
        )
    }

    const OK_TARGET: &str = "format = \"dotenv\"\noutput = \".env\"";
    const OK_VAR: &str = "A = { ref = \"i/f\" }";

    #[test]
    fn parses_adr_example() {
        let manifest = parse(EXAMPLE).unwrap();
        let local = &manifest.targets["local"];
        assert_eq!(local.format, Format::Dotenv);
        assert_eq!(
            local.destination,
            Destination::File {
                path: PathBuf::from("/project/.env.local"),
                mode: 0o600
            }
        );
        assert!(!local.vars["OPTIONAL_FLAG"].required);
        let production = &manifest.targets["production"];
        assert_eq!(production.format, Format::Json);
        assert!(production.vars["ACCOUNT_HASH_KEY"].protect_overwrite);
        assert!(matches!(
            &production.destination,
            Destination::Command { argv, .. } if argv == &["wrangler", "secret", "bulk"]
        ));
    }

    #[test]
    fn shorthand_uses_default_vault_and_explicit_ref_may_cross_vaults() {
        let manifest = parse(&minimal(
            OK_TARGET,
            "A = { ref = \"i/f\" }\nB = { ref = \"serk://other/i/f\" }",
        ))
        .unwrap();
        let vars = &manifest.targets["t"].vars;
        assert_eq!(vars["A"].reference.to_string(), "serk://v/i/f");
        assert!(vars["A"].required);
        assert_eq!(vars["B"].reference.vault(), "other");
    }

    #[test]
    fn shorthand_without_default_vault_is_error() {
        let text = minimal(OK_TARGET, OK_VAR).replace("default_vault = \"v\"\n", "");
        assert!(matches!(
            parse(&text),
            Err(ManifestError::NoDefaultVault { .. })
        ));
    }

    #[test]
    fn rejects_invalid_manifests() {
        let ok = minimal(OK_TARGET, OK_VAR);
        assert!(parse(&ok).is_ok());
        let cases = [
            ok.replace("schema = 1", "schema = 2"),
            ok.replace("schema = 1", "schema = \"1\""),
            ok.replace("schema = 1\n", ""),
            ok.replace("schema = 1", "schema = 1\nunknown = 1"),
            ok.replace("default_vault = \"v\"", "default_vault = \"a/b\""),
            "schema = 1\n".to_owned(),
            "schema = 1\n[targets]\n".to_owned(),
            minimal(&format!("{OK_TARGET}\nunknown = true"), OK_VAR),
            minimal("format = \"yaml\"\noutput = \".env\"", OK_VAR),
            minimal("format = \"dotenv\"", OK_VAR),
            minimal(&format!("{OK_TARGET}\npipe_to = [\"cat\"]"), OK_VAR),
            minimal("format = \"json\"\npipe_to = []", OK_VAR),
            minimal(
                "format = \"json\"\npipe_to = [\"cat\"]\nmode = \"0600\"",
                OK_VAR,
            ),
            minimal(&format!("{OK_TARGET}\nmode = \"0644\""), OK_VAR),
            minimal(&format!("{OK_TARGET}\nmode = 600"), OK_VAR),
            minimal(OK_TARGET, ""),
            minimal(OK_TARGET, "\"A-B\" = { ref = \"i/f\" }"),
            minimal(OK_TARGET, "A = { ref = \"v/i/f\" }"),
            minimal(OK_TARGET, "A = { ref = \"f\" }"),
            minimal(OK_TARGET, "A = { ref = \"op://v/i/f\" }"),
            minimal(OK_TARGET, "A = { ref = \"i/f\", requird = true }"),
        ];
        for text in cases {
            assert!(parse(&text).is_err(), "{text}");
        }
    }

    #[test]
    fn unknown_field_is_named() {
        let err = parse(&minimal(OK_TARGET, "A = { ref = \"i/f\", requird = true }")).unwrap_err();
        assert!(err.to_string().contains("requird"), "{err}");
    }

    #[test]
    fn errors_never_echo_values() {
        let cases = [
            minimal(OK_TARGET, "A = { ref = \"SECRETVALUE\" }"),
            minimal(
                OK_TARGET,
                "A = { ref = \"i/f\", required = \"SECRETVALUE\" }",
            ),
            minimal(OK_TARGET, "A = \"SECRETVALUE\""),
            minimal(OK_TARGET, "A = { ref = \"SECRETVALUE }"),
            minimal(OK_TARGET, "A = SECRETVALUE"),
            minimal("format = \"SECRETVALUE\"\noutput = \".env\"", OK_VAR),
            minimal(&format!("{OK_TARGET}\nmode = \"SECRETVALUE\""), OK_VAR),
        ];
        for text in cases {
            let err = parse(&text).unwrap_err();
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("SECRETVALUE"), "{shown}");
        }
    }
}
