//! Secret Key（128bit）の文字表記。
//!
//! WebUI（`web/src/lib/secretKey.ts`）と同じ形にする：RFC 4648 の base32（大文字、パディングなし、
//! 26 文字）を 5 文字ずつ `-` で区切る。入力では、区切り・空白・小文字を受け付ける。
//! 26 文字 × 5 ビット − 128 ビットの余り 2 ビットは 0 でなければならない。

use serk_core::SecretKey;
use serk_core::keys::SECRET_KEY_LEN;
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
/// 区切りを除いた文字数。
pub const SECRET_KEY_CHARS: usize = (SECRET_KEY_LEN * 8).div_ceil(5);

/// Secret Key を `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。
pub fn format(key: &SecretKey) -> Zeroizing<String> {
    let mut chars = Zeroizing::new(Vec::with_capacity(SECRET_KEY_CHARS));
    let mut value: u32 = 0;
    let mut bits = 0;
    for &b in key.as_bytes() {
        value = (value << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            chars.push(ALPHABET[((value >> (bits - 5)) & 31) as usize]);
            bits -= 5;
        }
        value &= (1 << bits) - 1;
    }
    if bits > 0 {
        chars.push(ALPHABET[((value << (5 - bits)) & 31) as usize]);
    }
    let mut out = Zeroizing::new(String::with_capacity(
        SECRET_KEY_CHARS + SECRET_KEY_CHARS / 5,
    ));
    for (i, c) in chars.iter().enumerate() {
        if i > 0 && i % 5 == 0 {
            out.push('-');
        }
        out.push(char::from(*c));
    }
    out
}

/// 入力された Secret Key を 16 バイトに戻す。形が違えば `None`（入力は返さない）。
pub fn parse(text: &str) -> Option<SecretKey> {
    let mut out = Zeroizing::new([0u8; SECRET_KEY_LEN]);
    let mut value: u32 = 0;
    let mut bits = 0;
    let mut index = 0;
    let mut count = 0;
    for c in text.chars() {
        if c == '-' || c.is_whitespace() {
            continue;
        }
        let upper = c.to_ascii_uppercase();
        let v = ALPHABET.iter().position(|&a| char::from(a) == upper)? as u32;
        count += 1;
        if count > SECRET_KEY_CHARS {
            return None;
        }
        value = (value << 5) | v;
        bits += 5;
        if bits >= 8 {
            if index < SECRET_KEY_LEN {
                out[index] = ((value >> (bits - 8)) & 0xff) as u8;
            }
            index += 1;
            bits -= 8;
        }
        value &= (1 << bits) - 1;
    }
    if count != SECRET_KEY_CHARS || index != SECRET_KEY_LEN || value != 0 {
        return None;
    }
    Some(SecretKey::from_bytes(*out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_the_webui_format() {
        // RFC 4648 の base32 で 0x00..0x0f を書いたもの（パディングなし）。
        let key = SecretKey::from_bytes(core::array::from_fn(|i| i as u8));
        let text = format(&key);
        assert_eq!(text.as_str(), "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4");
        assert_eq!(parse(&text), Some(key.clone()));
        assert_eq!(parse("aaaqeayeaudaocajbifqydiob4"), Some(key.clone()));
        assert_eq!(parse(" aaaqe-ayeau daoca-jbifq-ydiob-4\n"), Some(key));
    }

    #[test]
    fn round_trips_random_keys() {
        for _ in 0..50 {
            let key = SecretKey::generate().unwrap();
            assert_eq!(parse(&format(&key)), Some(key));
        }
    }

    #[test]
    fn rejects_wrong_length_alphabet_and_trailing_bits() {
        for bad in [
            "",
            "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB",
            "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4A",
            "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-1",
            // 末尾の余りビットが 0 でない（4 は 11100、5 は 11101）。
            "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-5",
        ] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }
}
