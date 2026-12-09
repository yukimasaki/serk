//! ワンタイムパスワード（TOTP）の今のコードを WebUI に出す（規則は `serk-core` の `totp` にだけある）。
//!
//! フィールドの値（セットアップキー）は `JsString` で受けて 1 文字ずつ読み、WASM メモリのコピーはゼロ化される
//! バッファにだけ置く（`&str` で受けると、`wasm-bindgen` が転送用のコピーをゼロ化せずに解放するため）。
//! コードは JavaScript の文字列にして返す（画面に出す値なので、JavaScript 側にも残る）。

use js_sys::{JsString, Object, Reflect};
use serk_core::Totp;
use serk_core::totp::TOTP_INPUT_MAX_LEN;
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

use crate::to_js_error;

/// UTF-16 のコード単位の並びを、ゼロ化されるバッファの文字列にする。対になっていないサロゲートは
/// U+FFFD にする（セットアップキーとして読めない文字なので、読むときに断られる）。
///
/// 1 つのコード単位は UTF-8 で 3 バイト以内なので、容量を先に確保して再確保（ゼロ化されないコピー）を起こさない。
/// 長すぎる値は読まずに断る。
fn collect_utf16(len: usize, units: impl IntoIterator<Item = u16>) -> Option<Zeroizing<String>> {
    if len > TOTP_INPUT_MAX_LEN {
        return None;
    }
    let mut text = Zeroizing::new(String::with_capacity(len * 3));
    for c in char::decode_utf16(units) {
        text.push(c.unwrap_or(char::REPLACEMENT_CHARACTER));
    }
    Some(text)
}

fn parse(len: usize, units: impl IntoIterator<Item = u16>) -> Result<Totp, serk_core::Error> {
    let text =
        collect_utf16(len, units).ok_or(serk_core::Error::MalformedTotp("値が長すぎます"))?;
    Totp::parse(&text)
}

/// JavaScript の時刻（秒、`Date.now() / 1000`）を UNIX 時刻の秒にする。負の値と NaN は断る。
fn unix_secs(seconds: f64) -> Option<u64> {
    (seconds.is_finite() && seconds >= 0.0).then(|| seconds.floor() as u64)
}

/// フィールドの値（`otpauth://` の URI か、Base32 のセットアップキー）から、`unix_seconds`（秒）の時点のコードを作る。
///
/// 戻り値は `{ code: string, remaining: number, period: number }`。`remaining` は次のコードに替わるまでの秒数。
/// 値を読めなければ、理由だけを書いたエラーを投げる（値は含めない）。
#[wasm_bindgen]
pub fn totp_code(value: &JsString, unix_seconds: f64) -> Result<Object, JsError> {
    let now = unix_secs(unix_seconds).ok_or_else(|| JsError::new("時刻が正しくありません"))?;
    let totp = parse(value.length() as usize, value.iter()).map_err(to_js_error)?;
    let code = totp.code_at(now).map_err(to_js_error)?;
    let out = Object::new();
    let set = |key: &str, v: JsValue| Reflect::set(&out, &JsValue::from_str(key), &v);
    set("code", JsString::from(code.code()).into())
        .and_then(|_| set("remaining", JsValue::from_f64(code.remaining() as f64)))
        .and_then(|_| set("period", JsValue::from_f64(code.period() as f64)))
        .map_err(|_| JsError::new("コードを返せませんでした"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serk_core::test_vectors::{TOTP_REJECTED, TOTP_VECTORS};

    fn utf16(s: &str) -> (usize, Vec<u16>) {
        let units: Vec<u16> = s.encode_utf16().collect();
        (units.len(), units)
    }

    #[test]
    fn follows_the_golden_vectors() {
        for v in TOTP_VECTORS {
            let (len, units) = utf16(v.input);
            let code = parse(len, units).unwrap().code_at(v.unix_secs).unwrap();
            assert_eq!(code.code(), v.code);
            assert_eq!(code.remaining(), v.remaining);
        }
        for (input, reason) in TOTP_REJECTED {
            let (len, units) = utf16(input);
            assert_eq!(
                parse(len, units).unwrap_err(),
                serk_core::Error::MalformedTotp(reason)
            );
        }
    }

    #[test]
    fn rejects_long_values_lone_surrogates_and_bad_times() {
        let long = "A".repeat(TOTP_INPUT_MAX_LEN + 1);
        let (len, units) = utf16(&long);
        // 長すぎる値は WASM メモリに写さずに断る。
        assert!(collect_utf16(len, units.clone()).is_none());
        assert!(parse(len, units).is_err());

        let mut units: Vec<u16> = "JBSWY3DPEHPK3PXP".encode_utf16().collect();
        units.insert(3, 0xd800);
        assert!(parse(units.len(), units).is_err());

        assert_eq!(unix_secs(59.9), Some(59));
        assert_eq!(unix_secs(-1.0), None);
        assert_eq!(unix_secs(f64::NAN), None);
        assert_eq!(unix_secs(f64::INFINITY), None);
    }

    #[test]
    fn capacity_is_enough_for_any_utf16_input() {
        // 3 バイトの文字（全角）だけでも、確保した容量を超えない。
        let (len, units) = utf16("ＡＡＡＡ");
        let text = collect_utf16(len, units).unwrap();
        assert_eq!(text.capacity(), len * 3);
        assert_eq!(text.len(), len * 3);
    }
}
