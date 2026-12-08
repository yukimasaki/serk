//! 値がすべて文字列の JSON オブジェクトを読む。
//!
//! 汎用のパーサはエスケープの展開に内部バッファを使い、失敗時にそこへ平文が残る。
//! ここでは元の表記の長さの容量を先に取った [`Zeroizing`] の文字列へ直接展開するので、
//! 途中で失敗しても読み込んだ値はすべて消去される。

use std::collections::BTreeMap;
use std::str::Chars;

use zeroize::Zeroizing;

/// 解釈できない入力（ネスト、文字列以外の値、重複したキーを含む）は `None`。
pub fn parse_string_object(text: &str) -> Option<BTreeMap<String, Zeroizing<String>>> {
    let mut chars = text.chars();
    let mut map = BTreeMap::new();
    expect(&mut chars, '{')?;
    let mut next = token(&mut chars)?;
    while next != '}' {
        if next != '"' {
            return None;
        }
        let key = string(&mut chars)?;
        expect(&mut chars, ':')?;
        expect(&mut chars, '"')?;
        let value = string(&mut chars)?;
        if map.insert(key.as_str().to_owned(), value).is_some() {
            return None;
        }
        next = match token(&mut chars)? {
            '}' => '}',
            ',' => match token(&mut chars)? {
                '"' => '"',
                _ => return None,
            },
            _ => return None,
        };
    }
    token(&mut chars).is_none().then_some(map)
}

/// 空白を飛ばして次の 1 文字を返す。
fn token(chars: &mut Chars<'_>) -> Option<char> {
    chars.find(|c| !matches!(c, ' ' | '\t' | '\n' | '\r'))
}

fn expect(chars: &mut Chars<'_>, wanted: char) -> Option<()> {
    (token(chars)? == wanted).then_some(())
}

/// 開きの `"` の直後から、閉じの `"` の手前までのバイト数。閉じていなければ `None`。
fn raw_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'"' => return Some(at),
            // エスケープされた文字は閉じの `"` ではない。
            b'\\' => at += 2,
            _ => at += 1,
        }
    }
    None
}

/// 開きの `"` の直後から、閉じの `"` までを展開する。
fn string(chars: &mut Chars<'_>) -> Option<Zeroizing<String>> {
    // 容量はこの文字列の元の表記の分だけ取る。展開後は元の表記より長くならないので、
    // 再確保は起きない。
    let mut out = Zeroizing::new(String::with_capacity(raw_len(chars.as_str())?));
    loop {
        let c = match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                'b' => '\u{8}',
                'f' => '\u{c}',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => unicode(chars)?,
                c @ ('"' | '\\' | '/') => c,
                _ => return None,
            },
            c if c < ' ' => return None,
            c => c,
        };
        out.push(c);
    }
}

fn hex4(chars: &mut Chars<'_>) -> Option<u32> {
    (0..4).try_fold(0, |code, _| Some(code * 16 + chars.next()?.to_digit(16)?))
}

fn unicode(chars: &mut Chars<'_>) -> Option<char> {
    let high = hex4(chars)?;
    if !(0xd800..0xdc00).contains(&high) {
        return char::from_u32(high);
    }
    if chars.next()? != '\\' || chars.next()? != 'u' {
        return None;
    }
    let low = hex4(chars)?;
    if !(0xdc00..0xe000).contains(&low) {
        return None;
    }
    char::from_u32(0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn agrees_with_serde_json_on_string_objects() {
        for text in [
            "{}",
            " { \"a\" : \"1\" , \"b\":\"\" } \n",
            r#"{"e":"\"\\\/\b\f\n\r\té😀é","A":"x"}"#,
        ] {
            let expected: BTreeMap<String, String> = serde_json::from_str(text).unwrap();
            let actual: BTreeMap<String, String> = parse_string_object(text)
                .unwrap()
                .into_iter()
                .map(|(k, v)| (k, v.as_str().to_owned()))
                .collect();
            assert_eq!(actual, expected, "{text}");
        }
    }

    #[test]
    fn each_string_reserves_only_its_own_length() {
        let long = "x".repeat(10_000);
        let text = format!(r#"{{"a":"1","b":"\n\u00e9","c":"{long}"}}"#);
        let map = parse_string_object(&text).unwrap();
        assert!(map["a"].capacity() <= "1".len(), "{}", map["a"].capacity());
        assert!(
            map["b"].capacity() <= r"\n\u00e9".len(),
            "{}",
            map["b"].capacity()
        );
        assert_eq!(map["b"].as_str(), "\né");
        assert_eq!(map["c"].as_str(), long);
    }

    #[test]
    fn rejects_everything_else() {
        for text in [
            "",
            "[]",
            "{",
            r#"{"a":1}"#,
            r#"{"a":{"b":"c"}}"#,
            r#"{"a":"1",}"#,
            r#"{,"a":"1"}"#,
            r#"{"a":"1" "b":"2"}"#,
            r#"{"a":"1","a":"2"}"#,
            r#"{"a":"1"} x"#,
            r#"{"a":"1\"#,
            r#"{"a":"1\""#,
            r#"{"a":"\x"}"#,
            r#"{"a":"\ud800"}"#,
            r#"{"a":"\ud800A"}"#,
            "{\"a\":\"line\nbreak\"}",
        ] {
            assert!(parse_string_object(text).is_none(), "{text:?}");
        }
    }
}
