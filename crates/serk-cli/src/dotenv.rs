//! `.env` の書き出しと、既存ファイルの読み取り。
//!
//! 読み手（Next.js の `@next/env`、Bun、Node.js の `parseEnv`）の間で解釈が割れる値は書き出さない。
//! 値は原則として単一引用符で囲む（引用符内のバックスラッシュや `#` がそのまま読まれる）。

use zeroize::Zeroizing;

/// 値を安全に書き出せない理由。値そのものは保持しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unsafe {
    Newline,
    ControlCharacter,
    DoubleQuote,
    Expansion,
    Backslash,
}

impl std::fmt::Display for Unsafe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Newline => "改行を含む",
            Self::ControlCharacter => "制御文字を含む",
            Self::DoubleQuote => "`\"` を含む",
            Self::Expansion => "`$NAME` / `${NAME}` の展開や `\\$` の解除で変わりうる `$` を含む",
            Self::Backslash => "末尾のバックスラッシュ、または `'` とバックスラッシュの両方を含む",
        })
    }
}

/// `.env` に書き出して、どの読み手でも同じ値になるかを確かめる。
pub fn check_value(value: &str) -> Result<(), Unsafe> {
    // 既存ファイルの解析（`scan`）と同じく、U+2028 / U+2029 も改行とみなす。
    if value.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        return Err(Unsafe::Newline);
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(Unsafe::ControlCharacter);
    }
    if value.contains('"') {
        return Err(Unsafe::DoubleQuote);
    }
    let expands = value.as_bytes().windows(2).any(|pair| {
        pair[0] == b'$'
            && (pair[1].is_ascii_alphanumeric() || matches!(pair[1], b'_' | b'{' | b'('))
    });
    // Bun と `@next/env` は `\$` を `$` に書き換えて読む。
    if expands || value.contains("\\$") {
        return Err(Unsafe::Expansion);
    }
    if value.ends_with('\\') || (value.contains('\'') && value.contains('\\')) {
        return Err(Unsafe::Backslash);
    }
    Ok(())
}

/// 検査済みの値から 1 行を作って `out` に足す。
fn push_line(out: &mut String, name: &str, value: &str) {
    let quote = if value.contains('\'') { '"' } else { '\'' };
    out.push_str(name);
    out.push('=');
    out.push(quote);
    out.push_str(value);
    out.push(quote);
    out.push('\n');
}

/// 書き出せない変数と理由の一覧。
pub type Rejected = Vec<(String, Unsafe)>;

fn check_all(vars: &[(&str, &str)]) -> Result<(), Rejected> {
    let rejected: Rejected = vars
        .iter()
        .filter_map(|(name, value)| {
            check_value(value)
                .err()
                .map(|why| ((*name).to_owned(), why))
        })
        .collect();
    if rejected.is_empty() {
        Ok(())
    } else {
        Err(rejected)
    }
}

fn lines_len(vars: &[(&str, &str)]) -> usize {
    vars.iter().map(|(n, v)| n.len() + v.len() + 4).sum()
}

/// `.env` の内容を作る。1 つでも危険な値があれば何も返さない。
pub fn render(vars: &[(&str, &str)]) -> Result<Zeroizing<String>, Rejected> {
    check_all(vars)?;
    // 再確保で平文の写しがヒープに残らないよう、先に容量を取る。
    let mut out = Zeroizing::new(String::with_capacity(lines_len(vars)));
    for (name, value) in vars {
        push_line(&mut out, name, value);
    }
    Ok(out)
}

/// 既存ファイルを、どの読み手でも同じに解釈できるとは言えない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unparseable;

struct Entry<'a> {
    /// 代入でない行（コメントや空行）は `None`。
    key: Option<&'a str>,
    /// 改行を含む元の文字列。複数行の値は 1 つにまとめる。
    raw: &'a str,
}

fn parse_assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start_matches('\u{feff}').trim_start();
    let line = match line.strip_prefix("export") {
        Some(rest) if rest.starts_with([' ', '\t']) => rest.trim_start(),
        _ => line,
    };
    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
        .unwrap_or(line.len());
    let (key, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let value = rest.strip_prefix('=').or_else(|| rest.strip_prefix(": "))?;
    (!key.is_empty()).then(|| (key, value.trim_start_matches([' ', '\t'])))
}

/// 閉じの引用符を探す。見つかれば、その後ろの文字列を返す。
///
/// 直前がバックスラッシュの引用符は、そこで閉じる読み手と閉じない読み手があるので判定しない。
fn after_close(text: &str, quote: char) -> Result<Option<&str>, Unparseable> {
    match text.find(quote) {
        None => Ok(None),
        Some(at) if text[..at].ends_with('\\') => Err(Unparseable),
        Some(at) => Ok(Some(&text[at + 1..])),
    }
}

/// 閉じの引用符の後ろに置けるのは、空白とコメントだけ。
fn require_end(rest: &str) -> Result<(), Unparseable> {
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(Unparseable)
    }
}

/// 行をコメント・空行・代入に分ける。どれでもない行があるファイルは判定しない
/// （読み手によって、前後の行とつなげて代入とみなすことがある）。
fn scan(text: &str) -> Result<Vec<Entry<'_>>, Unparseable> {
    // 単独の CR や U+2028 / U+2029 を改行とみなす読み手がある。
    let lone_cr = text
        .match_indices('\r')
        .any(|(at, _)| !text[at + 1..].starts_with('\n'));
    if lone_cr || text.contains(['\u{2028}', '\u{2029}']) {
        return Err(Unparseable);
    }
    let mut entries = Vec::new();
    let mut lines = text.split_inclusive('\n');
    let mut start = 0;
    while let Some(line) = lines.next() {
        let mut end = start + line.len();
        let assignment = parse_assignment(line);
        match assignment {
            None => require_end(line.trim_start_matches('\u{feff}'))?,
            Some((_, value)) => {
                let quote = value
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\'' | '`'));
                if let Some(quote) = quote {
                    let mut rest = after_close(&value[1..], quote)?;
                    while rest.is_none() {
                        let next = lines.next().ok_or(Unparseable)?;
                        end += next.len();
                        rest = after_close(next, quote)?;
                    }
                    require_end(rest.unwrap_or_default())?;
                }
            }
        }
        entries.push(Entry {
            key: assignment.map(|(key, _)| key),
            raw: &text[start..end],
        });
        start = end;
    }
    Ok(entries)
}

/// 既存の内容に `name` の代入があるかを返す。
pub fn contains_key(text: &str, name: &str) -> Result<bool, Unparseable> {
    Ok(scan(text)?.iter().any(|e| e.key == Some(name)))
}

#[derive(Debug)]
pub enum MergeError {
    Unparseable,
    Rejected(Rejected),
}

/// `vars` の行だけを差し替え、ほかの行はそのまま残す。無い変数は末尾に足す。
pub fn merge(existing: &str, vars: &[(&str, &str)]) -> Result<Zeroizing<String>, MergeError> {
    check_all(vars).map_err(MergeError::Rejected)?;
    let entries = scan(existing).map_err(|Unparseable| MergeError::Unparseable)?;
    let capacity = existing.len() + lines_len(vars) + 1;
    let mut out = Zeroizing::new(String::with_capacity(capacity));
    let mut written = vec![false; vars.len()];
    for entry in entries {
        let index = entry
            .key
            .and_then(|key| vars.iter().position(|(name, _)| *name == key));
        match index {
            // 同じ変数の 2 つ目以降の行は落とす（後の行が勝つと古い値が残る）。
            Some(i) if written[i] => {}
            Some(i) => {
                push_line(&mut out, vars[i].0, vars[i].1);
                written[i] = true;
            }
            None => out.push_str(entry.raw),
        }
    }
    for ((name, value), done) in vars.iter().zip(written) {
        if !done {
            if !out.is_empty() && !out.ends_with('\n') {
                out.push('\n');
            }
            push_line(&mut out, name, value);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_values_that_readers_disagree_on() {
        let cases = [
            ("a\nb", Unsafe::Newline),
            ("a\r", Unsafe::Newline),
            ("a\u{2028}b", Unsafe::Newline),
            ("a\u{2029}b", Unsafe::Newline),
            ("a\0b", Unsafe::ControlCharacter),
            ("a\"b", Unsafe::DoubleQuote),
            ("pre$HOME", Unsafe::Expansion),
            ("${HOME}", Unsafe::Expansion),
            ("$(id)", Unsafe::Expansion),
            ("pa$$word", Unsafe::Expansion),
            ("$1", Unsafe::Expansion),
            (r"a\$ b", Unsafe::Expansion),
            ("abc\\", Unsafe::Backslash),
            ("a'b\\n", Unsafe::Backslash),
        ];
        for (value, why) in cases {
            assert_eq!(check_value(value), Err(why), "{value:?}");
        }
    }

    #[test]
    fn quotes_safe_values() {
        let out = render(&[
            ("PLAIN", "abc # not a comment"),
            ("DOLLAR", "cost$ $ 5"),
            ("BACKSLASH", r"a\nb"),
            ("QUOTE", "it's"),
            ("EMPTY", ""),
        ])
        .unwrap();
        assert_eq!(
            out.as_str(),
            "PLAIN='abc # not a comment'\nDOLLAR='cost$ $ 5'\nBACKSLASH='a\\nb'\nQUOTE=\"it's\"\nEMPTY=''\n"
        );
    }

    #[test]
    fn merge_replaces_only_given_vars() {
        let existing = "# comment\nexport A=old\nKEEP=\"multi\nB=inside\nline\"\nA=older\nC=1";
        let out = merge(existing, &[("A", "new"), ("B", "added")]).unwrap();
        assert_eq!(
            out.as_str(),
            "# comment\nA='new'\nKEEP=\"multi\nB=inside\nline\"\nC=1\nB='added'\n"
        );
        assert_eq!(contains_key(existing, "A"), Ok(true));
        assert_eq!(contains_key(existing, "B"), Ok(false));
    }

    #[test]
    fn rendered_files_can_be_merged_again() {
        for value in ["a\u{2028}b", "a\u{2029}b"] {
            assert!(render(&[("A", value)]).is_err(), "{value:?}");
        }
        for value in ["it's", "tab\there", "x\u{2027}y", "😀"] {
            let out = render(&[("A", value)]).unwrap();
            assert_eq!(contains_key(&out, "A"), Ok(true), "{value:?}");
        }
    }

    #[test]
    fn ambiguous_files_are_unparseable() {
        let cases = [
            // Node.js は `\"` で閉じ、ほかの読み手は次の行まで値とみなしうる。
            "A=\"x\\\"\nKEY=\"keep\"\n",
            "A='x\\'\nKEY='keep'\n",
            "A=\"x\nB=1\" junk\nKEY=1\n",
            "A=\"a\"b\"\n",
            "A=\n\"x\nKEY=1\"\n",
            "KEY\n=1\n",
            "A=1\rKEY=2\n",
            "A=1\u{2028}KEY=2\n",
        ];
        for text in cases {
            assert_eq!(contains_key(text, "KEY"), Err(Unparseable), "{text:?}");
        }
        let fine = "\u{feff}# c\r\n\r\nA=\"x\" # c\r\nB=a\\\nKEY=1\r\n";
        assert_eq!(contains_key(fine, "KEY"), Ok(true));
    }

    #[test]
    fn unterminated_quote_is_unparseable() {
        assert_eq!(contains_key("A=\"open\nB=1\n", "B"), Err(Unparseable));
        assert!(matches!(
            merge("A='open\n", &[("B", "1")]),
            Err(MergeError::Unparseable)
        ));
    }
}
