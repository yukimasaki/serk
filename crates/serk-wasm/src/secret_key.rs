//! Secret Key の生成と文字表記を WebUI に出す（規則は `serk-core` の `secret_key` にだけある）。
//!
//! 表記の文字列は秘密の値なので、WASM メモリにゼロ化されないコピーを残さない。
//! - 表記：`serk-core` が `Zeroizing<String>` で作り、そこから `JsString` を作る（JavaScript 側が
//!   WASM メモリを直接読む）。Rust 側の文字列はドロップ時にゼロ化される
//! - 解釈：`&str` で受けると `wasm-bindgen` が WASM メモリへ写してゼロ化せずに解放するので、
//!   `JsString` で受けて 1 文字ずつ読む

use js_sys::{JsString, Uint8Array};
use serk_core::SecretKey;
use wasm_bindgen::prelude::*;

use crate::{copy_in, to_js_error};

/// 新しい Secret Key（16 バイト）を作る。
#[wasm_bindgen]
pub fn generate_secret_key() -> Result<Uint8Array, JsError> {
    let key = SecretKey::generate().map_err(to_js_error)?;
    Ok(Uint8Array::from(key.as_bytes().as_slice()))
}

fn format_inner(secret_key: &[u8]) -> Result<zeroize::Zeroizing<String>, serk_core::Error> {
    Ok(SecretKey::from_slice(secret_key)?.to_text())
}

/// 16 バイトの Secret Key を `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX-X` の形にする。長さが違えばエラー。
///
/// `secret_key` のバッファは呼び出し側で使い終わったら `fill(0)` すること。
#[wasm_bindgen]
pub fn format_secret_key(secret_key: &Uint8Array) -> Result<JsString, JsError> {
    let bytes = copy_in(secret_key);
    let text = format_inner(&bytes).map_err(to_js_error)?;
    Ok(JsString::from(text.as_str()))
}

/// UTF-16 のコード単位の並びを解釈する。対になっていないサロゲートは読めない文字として扱う。
fn parse_utf16(units: impl IntoIterator<Item = u16>) -> Option<SecretKey> {
    let chars = char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    SecretKey::parse_chars(chars).ok()
}

/// 入力された Secret Key を 16 バイトに戻す。形が違えば `undefined`（入力はエラーに含めない）。
///
/// 返した `Uint8Array` は、使い終わったら呼び出し側で `fill(0)` すること。
#[wasm_bindgen]
pub fn parse_secret_key(text: &JsString) -> Option<Uint8Array> {
    let key = parse_utf16(text.iter())?;
    Some(Uint8Array::from(key.as_bytes().as_slice()))
}

/// Secret Key の入力欄で、復旧キーの表記を判別する（ADR 0018 の 1）。
#[wasm_bindgen]
pub fn is_recovery_key_text(text: &JsString) -> bool {
    let chars = char::decode_utf16(text.iter()).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    serk_core::secret_key::has_recovery_key_format(chars)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serk_core::test_vectors::{
        SECRET_KEY_TEXT_ACCEPTED, SECRET_KEY_TEXT_REJECTED, SECRET_KEY_TEXT_VECTORS, decode_hex,
    };

    #[test]
    fn format_and_parse_follow_the_golden_vectors() {
        for v in SECRET_KEY_TEXT_VECTORS {
            let bytes = decode_hex(v.secret_key_hex);
            assert_eq!(format_inner(&bytes).unwrap().as_str(), v.text);
            let key = parse_utf16(v.text.encode_utf16()).unwrap();
            assert_eq!(key.as_bytes().as_slice(), bytes.as_slice());
        }
        for (input, hex) in SECRET_KEY_TEXT_ACCEPTED {
            let key = parse_utf16(input.encode_utf16()).unwrap();
            assert_eq!(key.as_bytes().to_vec(), decode_hex(hex), "{input:?}");
        }
        for input in SECRET_KEY_TEXT_REJECTED {
            assert!(parse_utf16(input.encode_utf16()).is_none(), "{input:?}");
        }
    }

    #[test]
    fn rejects_wrong_length_and_lone_surrogates() {
        assert!(format_inner(&[0u8; 15]).is_err());
        // 正しい表記の途中に、対になっていないサロゲートを混ぜる。
        let mut units: Vec<u16> = "AAAQE-AYEAU-DAOCA-JBIFQ-YDIOB-4".encode_utf16().collect();
        units.insert(3, 0xd800);
        assert!(parse_utf16(units).is_none());
    }
}
