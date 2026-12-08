//! Secret Key（128bit）の生成と文字表記（ADR 0003）。
//!
//! ネイティブ（CLI）と WASM（WebUI）は、この 1 か所の実装を使う。
//!
//! - 表記：RFC 4648 の base32（大文字、パディングなし）で 26 文字にし、5 文字ずつ `-` で区切る
//!   （`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X`）
//! - 解釈：`-` と空白（Unicode の White_Space と U+FEFF）を読み飛ばし、英字の大文字・小文字を区別しない。
//!   26 文字 × 5 ビット − 128 ビットの余り 2 ビットは 0 でなければならない（1 つの鍵の表記を 1 つにするため）
//!
//! エラーには入力を含めない（入力は秘密の値そのもの）。

use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::keys::{SECRET_KEY_LEN, SecretKey};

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
fn is_separator(c: char) -> bool {
    c == '-' || c.is_whitespace() || c == '\u{feff}'
}

/// base32 の 1 文字を 5 ビットの値にする。英字は大文字・小文字を区別しない。
fn decode_char(c: char) -> Option<u32> {
    match c.to_ascii_uppercase() {
        u @ 'A'..='Z' => Some(u32::from(u) - u32::from('A')),
        d @ '2'..='7' => Some(u32::from(d) - u32::from('2') + 26),
        _ => None,
    }
}

impl SecretKey {
    /// CSPRNG で新しい Secret Key を作る。
    pub fn generate() -> Result<Self> {
        let mut bytes = Zeroizing::new([0u8; SECRET_KEY_LEN]);
        getrandom::getrandom(bytes.as_mut_slice()).map_err(|_| Error::Random)?;
        Ok(Self::from_bytes(*bytes))
    }

    /// `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
    ///
    /// 最初に必要な容量を確保し、途中で再確保（ゼロ化されないコピー）が起きないようにする。
    pub fn to_text(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(SECRET_KEY_TEXT_LEN));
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
        for &b in self.as_bytes() {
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
                let v = decode_char(c).ok_or(Error::MalformedSecretKey)?;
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
            // 余りのビットは 0 でなければならない。
            if count != SECRET_KEY_CHARS || index != SECRET_KEY_LEN || value != 0 {
                return Err(Error::MalformedSecretKey);
            }
            Ok(())
        })();
        value.zeroize();
        result.map(|()| Self::from_bytes(*out))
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

    #[test]
    fn stops_reading_after_too_many_chars() {
        let mut seen = 0;
        let long = core::iter::repeat_n('A', 1000).inspect(|_| seen += 1);
        assert!(SecretKey::parse_chars(long).is_err());
        assert_eq!(seen, SECRET_KEY_CHARS + 1);
    }
}
