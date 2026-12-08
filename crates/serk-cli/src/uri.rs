//! `serk://<vault>/<item>/<field>` 参照のパーサ。
//!
//! 利用者が参照の代わりに秘密の値そのものを書いてしまうことがあるので、
//! エラーには入力の文字列を含めず、どの部分がどう誤っているかだけを返す。

use std::fmt;
use std::str::FromStr;

/// 参照のスキーム。
pub const SCHEME: &str = "serk://";

/// 参照を構成する部分の名前。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Segment {
    Vault,
    Item,
    Field,
}

impl fmt::Display for Segment {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Vault => "vault",
            Self::Item => "item",
            Self::Field => "field",
        })
    }
}

/// 参照の誤り。入力の文字列は保持しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UriError {
    #[error("参照は `serk://` で始めてください")]
    Scheme,
    #[error("参照は `serk://<vault>/<item>/<field>` の 3 つの部分で書いてください")]
    SegmentCount,
    #[error("参照の {0} が空です")]
    Empty(Segment),
    #[error("参照の {0} に使えない文字があります（使えるのは文字・数字・`-`・`_`・`.`）")]
    InvalidCharacter(Segment),
}

/// 検証済みのシークレット参照。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SecretRef {
    vault: String,
    item: String,
    field: String,
}

impl SecretRef {
    /// 3 つの部分を検証して参照を作る。
    pub fn new(vault: &str, item: &str, field: &str) -> Result<Self, UriError> {
        validate_segment(Segment::Vault, vault)?;
        validate_segment(Segment::Item, item)?;
        validate_segment(Segment::Field, field)?;
        Ok(Self {
            vault: vault.to_owned(),
            item: item.to_owned(),
            field: field.to_owned(),
        })
    }

    pub fn vault(&self) -> &str {
        &self.vault
    }

    pub fn item(&self) -> &str {
        &self.item
    }

    pub fn field(&self) -> &str {
        &self.field
    }
}

impl FromStr for SecretRef {
    type Err = UriError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let path = input.strip_prefix(SCHEME).ok_or(UriError::Scheme)?;
        let mut parts = path.split('/');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(vault), Some(item), Some(field), None) => Self::new(vault, item, field),
            _ => Err(UriError::SegmentCount),
        }
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{SCHEME}{}/{}/{}", self.vault, self.item, self.field)
    }
}

/// Vault・アイテム・フィールドの名前を検証する。
pub fn validate_segment(segment: Segment, value: &str) -> Result<(), UriError> {
    if value.is_empty() {
        return Err(UriError::Empty(segment));
    }
    let allowed = |c: char| c.is_alphanumeric() || matches!(c, '-' | '_' | '.');
    if value == "." || value == ".." || !value.chars().all(allowed) {
        return Err(UriError::InvalidCharacter(segment));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_displays_reference() {
        let r: SecretRef = "serk://myapp/local/DATABASE_URL".parse().unwrap();
        assert_eq!(
            (r.vault(), r.item(), r.field()),
            ("myapp", "local", "DATABASE_URL")
        );
        assert_eq!(r.to_string(), "serk://myapp/local/DATABASE_URL");
        assert!("serk://開発/api-v1.2/トークン".parse::<SecretRef>().is_ok());
    }

    #[test]
    fn rejects_malformed_references() {
        let cases = [
            ("op://a/b/c", UriError::Scheme),
            ("SERK://a/b/c", UriError::Scheme),
            (" serk://a/b/c", UriError::Scheme),
            ("serk://a/b", UriError::SegmentCount),
            ("serk://a/b/c/d", UriError::SegmentCount),
            ("serk://a/b/c/", UriError::SegmentCount),
            ("serk:///b/c", UriError::Empty(Segment::Vault)),
            ("serk://a//c", UriError::Empty(Segment::Item)),
            ("serk://a/b/", UriError::Empty(Segment::Field)),
            ("serk://a/../c", UriError::InvalidCharacter(Segment::Item)),
            ("serk://a/b/c d", UriError::InvalidCharacter(Segment::Field)),
            (
                "serk://a/b/c?x=1",
                UriError::InvalidCharacter(Segment::Field),
            ),
            ("serk://a/b/c\n", UriError::InvalidCharacter(Segment::Field)),
            (
                "serk://a%2F/b/c",
                UriError::InvalidCharacter(Segment::Vault),
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(input.parse::<SecretRef>(), Err(expected), "{input:?}");
        }
    }

    #[test]
    fn error_does_not_echo_input() {
        for input in ["sk-live-SECRETVALUE", "serk://a/b/SECRETVALUE$"] {
            let err = input.parse::<SecretRef>().unwrap_err();
            assert!(!format!("{err} {err:?}").contains("SECRETVALUE"));
        }
    }
}
