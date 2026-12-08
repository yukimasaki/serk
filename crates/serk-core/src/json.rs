//! 秘密の値を含む JSON の読み書き。
//!
//! `serde_json` は、書き出し先の `Vec` が足りなくなると拡張し、平文を含む古い領域をゼロ化せずに
//! 解放する。読み込みでは、エスケープ（`\n`・`\"`・`\uXXXX` など）を含む文字列を内部の作業用
//! バッファに展開し、そのバッファもゼロ化しない。このモジュールはどちらも避ける。
//!
//! - 書き出し：[`to_vec_zeroizing`] が先に大きさを数え、その大きさのバッファへ一度で書く
//! - 読み込み：文字列を入力から借用した生の JSON（`RawValue`）のまま受け取り、ここで直接、
//!   確保し直さない `String` に展開する。`serde_json` の作業用バッファは使われない。
//!   アイテムと Vault メタデータは、まず全体を `RawValue` の形で解析し、形がそろってから
//!   ゼロ化される構造体へ 1 つずつ展開する（途中で失敗しても、展開した値は構造体ごと消える）。
//!   ほかの構造体の秘密のフィールドには [`secret_zeroizing_string`] を使う
//!
//! 入力（`&[u8]`）は呼び出し側がゼロ化できるバッファで持つこと（[`crate::Plaintext`] など）。
//! 借用できる入力（`serde_json::from_slice` / `from_str`）からだけ読める。`from_reader` や
//! `from_value` では、文字列を借用できないのでエラーになる。

use serde::Serialize;
use serde::de::{Deserialize, Deserializer, Error as _};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// `value` を JSON にし、ドロップ時にゼロ化されるバッファで返す。
///
/// 先に書き出す大きさを数えてから、その容量を確保したバッファへ書くので、途中で確保し直さず、
/// ゼロ化されないコピーが残らない。
pub fn to_vec_zeroizing<T: Serialize + ?Sized>(value: &T) -> Result<Zeroizing<Vec<u8>>> {
    let mut counter = ByteCounter(0);
    serde_json::to_writer(&mut counter, value).map_err(|_| Error::MalformedPayload)?;
    let mut out = Zeroizing::new(Vec::with_capacity(counter.0));
    serde_json::to_writer(&mut *out, value).map_err(|_| Error::MalformedPayload)?;
    Ok(out)
}

/// 書き出すバイト数だけを数える `io::Write`。
struct ByteCounter(usize);

impl std::io::Write for ByteCounter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 += buf.len();
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// 秘密を含む文字列を、ドロップ時にゼロ化される型で読む（`#[serde(deserialize_with = "...")]` 用）。
///
/// 構造体のほかのフィールドで解析に失敗しても、読み終えた値は `Zeroizing` のまま捨てられる。
pub fn secret_zeroizing_string<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> core::result::Result<Zeroizing<String>, D::Error> {
    let raw = <&'de RawValue>::deserialize(deserializer)?;
    unescape(raw)
        .map(Zeroizing::new)
        .ok_or_else(|| D::Error::custom("文字列ではありません"))
}

/// 入力から借用した JSON の文字列リテラル（引用符を含む）を展開する。文字列でなければ `None`。
///
/// 展開後は元の表記より長くならないので、元の長さぶんを先に確保し、確保し直さない。途中で
/// 失敗したときは、書きかけのバッファをゼロ化してから捨てる。
///
/// 戻り値の `String` は、呼び出し側がすぐにゼロ化される場所（`ZeroizeOnDrop` の構造体の
/// フィールドなど）へ移すこと。
pub(crate) fn unescape(raw: &RawValue) -> Option<String> {
    let inner = raw.get().strip_prefix('"')?.strip_suffix('"')?;
    let mut out = Zeroizing::new(String::with_capacity(inner.len()));
    let bytes = inner.as_bytes();
    let mut i = 0;
    let mut run_start = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'\\' => {
                out.push_str(&inner[run_start..i]);
                let esc = *bytes.get(i + 1)?;
                i += 2;
                let ch = match esc {
                    b'"' => '"',
                    b'\\' => '\\',
                    b'/' => '/',
                    b'b' => '\u{8}',
                    b'f' => '\u{c}',
                    b'n' => '\n',
                    b'r' => '\r',
                    b't' => '\t',
                    b'u' => {
                        let hi = hex4(bytes.get(i..i + 4)?)?;
                        i += 4;
                        if (0xD800..0xDC00).contains(&hi) {
                            // サロゲートペアの後半が続くはず。
                            if bytes.get(i..i + 2)? != b"\\u" {
                                return None;
                            }
                            let lo = hex4(bytes.get(i + 2..i + 6)?)?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return None;
                            }
                            i += 6;
                            char::from_u32(0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00))?
                        } else {
                            char::from_u32(hi)?
                        }
                    }
                    _ => return None,
                };
                out.push(ch);
                run_start = i;
            }
            b if b < 0x20 => return None,
            _ => i += 1,
        }
    }
    out.push_str(&inner[run_start..]);
    Some(core::mem::take(&mut *out))
}

fn hex4(digits: &[u8]) -> Option<u32> {
    digits
        .iter()
        .try_fold(0u32, |acc, &d| Some(acc * 16 + char::from(d).to_digit(16)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Probe<'a> {
        #[serde(borrow)]
        value: &'a RawValue,
    }

    fn read(json: &str) -> Option<String> {
        let probe: Probe<'_> = serde_json::from_str(json).ok()?;
        unescape(probe.value)
    }

    #[test]
    fn unescapes_like_serde_json() {
        let samples = [
            "plain",
            "line1\nline2\r\n\ttab",
            "quote \" backslash \\ slash /",
            "日本語と絵文字 🔑",
            "\u{1}\u{1f}",
            "",
        ];
        for s in samples {
            let json = serde_json::to_string(&serde_json::json!({ "value": s })).unwrap();
            assert_eq!(read(&json).as_deref(), Some(s));
        }
        // \u 表記（サロゲートペアを含む）。
        assert_eq!(
            read(r#"{"value": "\u0041\u00e9\ud83d\udd11\/"}"#).as_deref(),
            Some("Aé🔑/")
        );
    }

    #[test]
    fn rejects_non_strings_and_broken_escapes() {
        for json in [
            r#"{"value": 1}"#,
            r#"{"value": null}"#,
            r#"{"value": ["x"]}"#,
            r#"{"value": "\ud83d"}"#,
            r#"{"value": "\udd11"}"#,
        ] {
            assert!(read(json).is_none(), "{json}");
        }
    }

    #[derive(serde::Deserialize)]
    struct SecretProbe {
        #[serde(deserialize_with = "secret_zeroizing_string")]
        value: Zeroizing<String>,
    }

    #[test]
    fn secret_zeroizing_string_reads_escapes() {
        let probe: SecretProbe = serde_json::from_str(r#"{"value": "a\nb"}"#).unwrap();
        assert_eq!(probe.value.as_str(), "a\nb");
        assert!(serde_json::from_str::<SecretProbe>(r#"{"value": 1}"#).is_err());
    }

    #[test]
    fn to_vec_zeroizing_matches_serde_json_and_does_not_reallocate() {
        let value = serde_json::json!({ "a": "x\ny", "b": [1, 2, 3], "c": "🔑".repeat(100) });
        let out = to_vec_zeroizing(&value).unwrap();
        assert_eq!(
            out.as_slice(),
            serde_json::to_vec(&value).unwrap().as_slice()
        );
        assert_eq!(out.len(), out.capacity());
    }
}
