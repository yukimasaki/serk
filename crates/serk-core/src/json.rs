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

use std::borrow::Cow;

use serde::Serialize;
use serde::de::{Deserialize, Deserializer, Error as _, MapAccess, Visitor};
use serde::ser::{Error as _, SerializeMap};
use serde_json::value::RawValue;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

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

// ---------------------------------------------------------------------------
// クライアントが知らない欄（#143）
// ---------------------------------------------------------------------------

/// JSON のオブジェクトのうち、このクライアントが知らない欄（#143）。
///
/// 新しい版のクライアントが Vault のメタデータやアイテムに足した欄を、前の版のクライアントが
/// 復号して暗号化し直すときに落とさないよう、元の JSON の表記のまま控え、書き出すときに知っている
/// 欄のあとへそのまま戻す。値は秘密の値でありうるものとして扱う（ドロップ時にゼロ化し、`Debug` には
/// 件数だけを出す）。
#[derive(Clone, Default, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct UnknownFields(Vec<UnknownField>);

#[derive(Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
struct UnknownField {
    key: String,
    /// 値の JSON の表記（入力のまま）。
    raw: String,
}

impl UnknownFields {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// 控えた欄を、知っている欄のあとに書き出す。
    pub(crate) fn serialize_into<M: SerializeMap>(
        &self,
        map: &mut M,
    ) -> core::result::Result<(), M::Error> {
        for f in &self.0 {
            // 控えた表記を借用したまま書き出す（`RawValue` を作り直さず、コピーを残さない）
            let raw: &RawValue = serde_json::from_str(&f.raw).map_err(M::Error::custom)?;
            map.serialize_entry(&f.key, raw)?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for UnknownFields {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "UnknownFields({})", self.0.len())
    }
}

/// 入力から借用したまま読んだ JSON のオブジェクト（欄の名前と値の表記を、入力の順に持つ）。
///
/// - 同じ名前の欄が 2 つ以上あれば、後の値を採り、位置は最初の欄のままにする（JS の `JSON.parse` と同じ）。
///   重複は名前の索引で確かめ、欄の数に比例する時間で読む
/// - オブジェクトでない JSON（構造体の欄を順に並べた配列の形）は読まない。`derive(Deserialize)` の
///   構造体だったころは読めたが、serk のどの版も書かない形なので、意図して読まなくした
/// - エスケープを含む欄の名前は、展開した名前（`Cow::Owned`）を、捨てるときにゼロ化する
pub(crate) struct RawObject<'a>(Vec<(Cow<'a, str>, &'a RawValue)>);

impl Drop for RawObject<'_> {
    fn drop(&mut self) {
        for (k, _) in &mut self.0 {
            if let Cow::Owned(k) = k {
                k.zeroize();
            }
        }
    }
}

impl<'a> RawObject<'a> {
    /// 知っている欄を取り出す（取り出した欄は、知らない欄に数えない）。
    pub(crate) fn take(&mut self, key: &str) -> Option<&'a RawValue> {
        let i = self.0.iter().position(|(k, _)| k == key)?;
        let (k, v) = self.0.remove(i);
        if let Cow::Owned(mut k) = k {
            k.zeroize();
        }
        Some(v)
    }

    /// 値が `null` なら無いものとして取り出す（`Option<T>` の欄と同じ扱い）。
    pub(crate) fn take_opt(&mut self, key: &str) -> Option<&'a RawValue> {
        self.take(key).filter(|v| v.get() != "null")
    }

    /// 残った（知らない）欄を控える。
    pub(crate) fn into_unknown(mut self) -> UnknownFields {
        let mut out = UnknownFields(Vec::with_capacity(self.0.len()));
        for (key, raw) in self.0.drain(..) {
            out.0.push(UnknownField {
                key: key.into_owned(),
                raw: raw.get().to_owned(),
            });
        }
        out
    }
}

thread_local! {
    /// 欄の名前の索引に使うハッシュ（`HashMap` の既定と同じく、プロセスごとに乱数で鍵を決める）。
    static BUILD_HASHER: std::collections::hash_map::RandomState = std::collections::hash_map::RandomState::new();
}

impl<'de> Deserialize<'de> for RawObject<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> core::result::Result<Self, D::Error> {
        struct Key<'a>(Cow<'a, str>);
        impl<'de> Deserialize<'de> for Key<'de> {
            fn deserialize<D: Deserializer<'de>>(d: D) -> core::result::Result<Self, D::Error> {
                struct V;
                impl<'de> Visitor<'de> for V {
                    type Value = Key<'de>;
                    fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                        f.write_str("欄の名前")
                    }
                    fn visit_borrowed_str<E>(
                        self,
                        v: &'de str,
                    ) -> core::result::Result<Key<'de>, E> {
                        Ok(Key(Cow::Borrowed(v)))
                    }
                    fn visit_str<E>(self, v: &str) -> core::result::Result<Key<'de>, E> {
                        Ok(Key(Cow::Owned(v.to_owned())))
                    }
                }
                d.deserialize_str(V)
            }
        }
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = RawObject<'de>;
            fn expecting(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("JSON のオブジェクト")
            }
            fn visit_map<A: MapAccess<'de>>(
                self,
                mut map: A,
            ) -> core::result::Result<RawObject<'de>, A::Error> {
                let mut out = RawObject(Vec::new());
                // 名前から位置への索引（名前は秘密でありうるので、`out` の名前を借りずに位置だけを持つ）
                let mut index: std::collections::HashMap<u64, Vec<usize>> =
                    std::collections::HashMap::new();
                while let Some(Key(k)) = map.next_key::<Key<'de>>()? {
                    let v = map.next_value::<&'de RawValue>()?;
                    let h = {
                        use std::hash::{BuildHasher as _, Hasher as _};
                        let mut h = BUILD_HASHER.with(|b| b.build_hasher());
                        h.write(k.as_bytes());
                        h.finish()
                    };
                    let slot = index.entry(h).or_default();
                    match slot.iter().copied().find(|&i| out.0[i].0 == k) {
                        Some(i) => {
                            out.0[i].1 = v;
                            if let Cow::Owned(mut k) = k {
                                k.zeroize();
                            }
                        }
                        None => {
                            slot.push(out.0.len());
                            out.0.push((k, v));
                        }
                    }
                }
                Ok(out)
            }
        }
        deserializer.deserialize_map(V)
    }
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
