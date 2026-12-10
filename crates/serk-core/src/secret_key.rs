//! Secret Key（128bit）の生成と文字表記（ADR 0003）。
//!
//! ネイティブ（CLI）と WASM（WebUI）は、この 1 か所の実装を使う。
//!
//! - 表記：RFC 4648 の base32（大文字、パディングなし）で 26 文字にし、5 文字ずつ `-` で区切る
//!   （`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X`）
//! - 解釈：`-` と空白（Unicode の White_Space と U+FEFF）を読み飛ばし、英字の大文字・小文字を区別しない。
//!   変更前の WebUI（`toUpperCase()`）で base32 の文字になった 10 文字（[`SPECIAL_UPPERCASE`]。`ı`（U+0131）は
//!   `I`、`ß`（U+00DF）は `SS`）も読む。26 文字 × 5 ビット − 128 ビットの余り 2 ビットは 0 でなければならない（1 つの鍵の表記を 1 つにするため）
//!
//! エラーには入力を含めない（入力は秘密の値そのもの）。

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::keys::{RecoveryKey, SECRET_KEY_LEN, SecretKey};

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// 区切りを除いた文字数（26）。
pub const SECRET_KEY_CHARS: usize = (SECRET_KEY_LEN * 8).div_ceil(5);
/// 何文字ごとに `-` で区切るか。
pub const SECRET_KEY_GROUP: usize = 5;
/// 区切りを含めた表記の長さ（31）。
pub const SECRET_KEY_TEXT_LEN: usize = SECRET_KEY_CHARS + (SECRET_KEY_CHARS - 1) / SECRET_KEY_GROUP;

/// 解釈で読み飛ばす文字か。
///
/// Rust の `char::is_whitespace`（Unicode の White_Space）に、JavaScript の `\s` が含む U+FEFF を足す。
/// 変更前の WebUI（`\s`）と CLI（`is_whitespace`）のどちらで読めた入力も読めるようにするため。
pub(crate) fn is_separator(c: char) -> bool {
    c == '-' || c.is_whitespace() || c == '\u{feff}'
}

/// ASCII の英数字以外で、変更前の WebUI の `toUpperCase()` が base32 の文字だけにした文字と、その結果。
///
/// Bun（JavaScriptCore）で U+0000〜U+10FFFF のすべてに `toUpperCase()` をかけて洗い出した。
/// `char::to_uppercase` を使わずに表で持つのは、結果がツールチェーンの Unicode の版で変わらないようにするため
/// （新しい Unicode では U+1DF95 も `SS` になる）。読める入力を変えるときは ADR 0003 も直す。
pub const SPECIAL_UPPERCASE: &[(char, &str)] = &[
    ('\u{00df}', "SS"),
    ('\u{0131}', "I"),
    ('\u{017f}', "S"),
    ('\u{fb00}', "FF"),
    ('\u{fb01}', "FI"),
    ('\u{fb02}', "FL"),
    ('\u{fb03}', "FFI"),
    ('\u{fb04}', "FFL"),
    ('\u{fb05}', "ST"),
    ('\u{fb06}', "ST"),
];

/// 1 文字を大文字にする。ASCII の英字は大文字に、[`SPECIAL_UPPERCASE`] の文字は表の文字列にし、
/// ほかの文字はそのまま返す（base32 の文字ではないので、読むときに断られる）。
fn uppercase(c: char, buf: &mut [u8; 4]) -> &str {
    match SPECIAL_UPPERCASE.iter().find(|(from, _)| *from == c) {
        Some((_, upper)) => upper,
        None => c.to_ascii_uppercase().encode_utf8(buf),
    }
}

/// 大文字化した base32 の 1 文字を 5 ビットの値にする。
fn decode_upper(c: char) -> Option<u32> {
    match c {
        u @ 'A'..='Z' => Some(u32::from(u) - u32::from('A')),
        d @ '2'..='7' => Some(u32::from(d) - u32::from('2') + 26),
        _ => None,
    }
}

impl SecretKey {
    /// CSPRNG で新しい Secret Key を作る。
    pub fn generate() -> Result<Self> {
        Self::random()
    }

    /// `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
    pub fn to_text(&self) -> Zeroizing<String> {
        format_key(self.as_bytes(), "")
    }

    /// 文字列の表記を解釈する。形が違えば [`Error::MalformedSecretKey`]。
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_chars(text.chars())
    }

    /// 文字の並びから解釈する（WASM で、JavaScript の文字列を WASM メモリへ写さずに読むため）。
    ///
    /// 区切りを除いた文字が 26 文字を超えたところで読むのをやめる。
    pub fn parse_chars<I: IntoIterator<Item = char>>(chars: I) -> Result<Self> {
        let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        let mut value: u32 = 0;
        let mut bits = 0;
        let mut index = 0;
        let mut count = 0;
        let result = (|| {
            for c in chars {
                if is_separator(c) {
                    continue;
                }
                // 変更前の WebUI は入力全体に `toUpperCase()` をかけてから読んでいたので、同じ大文字化を
                // してから読む（`ß` は 2 文字の `SS` になる）。
                let mut buf = Zeroizing::new([0u8; 4]);
                for upper in uppercase(c, &mut buf).chars() {
                    let v = decode_upper(upper).ok_or(Error::MalformedSecretKey)?;
                    count += 1;
                    if count > SECRET_KEY_CHARS {
                        return Err(Error::MalformedSecretKey);
                    }
                    value = (value << 5) | v;
                    bits += 5;
                    if bits >= 8 {
                        // 26 文字なら 16 バイトちょうどで止まるので、index は範囲を超えない。
                        out[index] = ((value >> (bits - 8)) & 0xff) as u8;
                        index += 1;
                        bits -= 8;
                    }
                    value &= (1 << bits) - 1;
                }
            }
            // 余りのビットは 0 でなければならない。
            if count != SECRET_KEY_CHARS || index != SECRET_KEY_LEN || value != 0 {
                return Err(Error::MalformedSecretKey);
            }
            Ok(())
        })();
        value.zeroize();
        result.map(|()| Self::from_array(&out))
    }
}

/// 再確保で秘密の値のコピーを残さないよう、最初に必要な容量を確保する。
fn format_key(bytes: &[u8; SECRET_KEY_LEN], prefix: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(prefix.len() + SECRET_KEY_TEXT_LEN));
    out.push_str(prefix);
    let mut written = 0;
    let mut push = |out: &mut String, index: u32| {
        if written > 0 && written % SECRET_KEY_GROUP == 0 {
            out.push('-');
        }
        out.push(char::from(ALPHABET[(index & 31) as usize]));
        written += 1;
    };
    let mut value: u32 = 0;
    let mut bits = 0;
    for &b in bytes {
        value = (value << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            push(&mut out, value >> (bits - 5));
            bits -= 5;
        }
        value &= (1 << bits) - 1;
    }
    if bits > 0 {
        push(&mut out, value << (5 - bits));
    }
    value.zeroize();
    out
}

pub const RECOVERY_KEY_PREFIX: &str = "RK-";
pub const RECOVERY_KEY_TEXT_LEN: usize = RECOVERY_KEY_PREFIX.len() + SECRET_KEY_TEXT_LEN;

fn take_recovery_prefix(chars: &mut impl Iterator<Item = char>) -> bool {
    ['R', 'K'].into_iter().all(|expected| {
        chars
            .next()
            .is_some_and(|c| c.eq_ignore_ascii_case(&expected))
    })
}

/// 区切りを除き、読み取りと同じ大文字化をすると 28 文字で、先頭が `RK` かを判定する（ADR 0018 の 1）。
/// 26 文字の Secret Key は、同じ 2 文字から始まっても復旧キーとして扱わない。
pub fn has_recovery_key_format(chars: impl IntoIterator<Item = char>) -> bool {
    let mut chars = chars.into_iter().filter(|c| !is_separator(*c));
    if !take_recovery_prefix(&mut chars) {
        return false;
    }
    let mut count = 0;
    let mut buf = Zeroizing::new([0u8; 4]);
    for c in chars {
        count += uppercase(c, &mut buf).chars().count();
        if count > SECRET_KEY_CHARS {
            return false;
        }
    }
    count == SECRET_KEY_CHARS
}

impl RecoveryKey {
    /// CSPRNG で新しい復旧キーを作る。
    pub fn generate() -> Result<Self> {
        Self::random()
    }

    /// `RK-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
    pub fn to_text(&self) -> Zeroizing<String> {
        format_key(self.as_bytes(), RECOVERY_KEY_PREFIX)
    }

    /// 文字列の表記を解釈する。形が違えば [`Error::MalformedRecoveryKey`]。
    pub fn parse(text: &str) -> Result<Self> {
        Self::parse_chars(text.chars())
    }

    /// `RK` のあとは Secret Key と同じ規則で読む。
    pub fn parse_chars(chars: impl IntoIterator<Item = char>) -> Result<Self> {
        let mut chars = chars.into_iter().filter(|c| !is_separator(*c));
        if !take_recovery_prefix(&mut chars) {
            return Err(Error::MalformedRecoveryKey);
        }
        let body = SecretKey::parse_chars(chars).map_err(|_| Error::MalformedRecoveryKey)?;
        Ok(Self::from_array(body.as_bytes()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lengths() {
        assert_eq!(SECRET_KEY_CHARS, 26);
        assert_eq!(SECRET_KEY_TEXT_LEN, 31);
    }

    #[test]
    fn round_trips_random_keys() {
        for _ in 0..200 {
            let key = SecretKey::generate().unwrap();
            let text = key.to_text();
            assert_eq!(text.len(), SECRET_KEY_TEXT_LEN);
            assert_eq!(SecretKey::parse(&text), Ok(key.clone()));
            assert_eq!(SecretKey::parse(&text.to_ascii_lowercase()), Ok(key));
        }
    }

    #[test]
    fn to_text_does_not_reallocate() {
        let key = SecretKey::from_bytes([0xff; SECRET_KEY_LEN]);
        let text = key.to_text();
        assert_eq!(text.capacity(), SECRET_KEY_TEXT_LEN);
    }

    #[test]
    fn error_does_not_contain_the_input() {
        let err = SecretKey::parse("AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-5").unwrap_err();
        assert_eq!(err, Error::MalformedSecretKey);
        assert!(!err.to_string().contains("AAAQE"));
    }

    /// 表の文字は、Rust の Unicode の大文字化でも同じ文字列になる（表の写し間違いを見つける）。
    #[test]
    fn special_uppercase_matches_unicode() {
        for (c, upper) in SPECIAL_UPPERCASE {
            assert_eq!(c.to_uppercase().collect::<String>(), *upper, "{c:?}");
            assert!(upper.chars().all(|u| decode_upper(u).is_some()), "{c:?}");
        }
    }

    /// ASCII の英数字と表の文字のほかに、base32 として読める文字は無い。
    #[test]
    fn only_ascii_and_the_table_are_read() {
        let mut buf = [0u8; 4];
        let read: Vec<char> = (0..=0x10_ffffu32)
            .filter_map(char::from_u32)
            .filter(|c| !c.is_ascii_alphanumeric())
            .filter(|&c| {
                uppercase(c, &mut buf)
                    .chars()
                    .all(|u| decode_upper(u).is_some())
            })
            .collect();
        let table: Vec<char> = SPECIAL_UPPERCASE.iter().map(|(c, _)| *c).collect();
        assert_eq!(read, table);
    }

    #[test]
    fn stops_reading_after_too_many_chars() {
        let mut seen = 0;
        let long = core::iter::repeat_n('A', 1000).inspect(|_| seen += 1);
        assert!(SecretKey::parse_chars(long).is_err());
        assert_eq!(seen, SECRET_KEY_CHARS + 1);
    }
}
