//! `.env` の書き出しと、既存ファイルの読み取り。
//!
//! 読み手（Next.js の `@next/env`、Bun、Node.js の `parseEnv`）の間で解釈が割れる値は書き出さない。
//! 値は原則として単一引用符で囲む（引用符内のバックスラッシュや `#` がそのまま読まれる）。

use std::collections::BTreeSet;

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
    check(value, Mode::Write)
}

/// 値を書き出すのか、どの形の値を読むのか。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Write,
    /// 単一引用符の中（`"` はそのまま読まれる）。
    SingleQuoted,
    /// 引用符の外（バックスラッシュはそのまま読まれる）。
    Unquoted,
}

fn check(value: &str, mode: Mode) -> Result<(), Unsafe> {
    // 既存ファイルの解析（`scan`）と同じく、U+2028 / U+2029 も改行とみなす。
    if value.contains(['\n', '\r', '\u{2028}', '\u{2029}']) {
        return Err(Unsafe::Newline);
    }
    if value.chars().any(|c| c.is_control() && c != '\t') {
        return Err(Unsafe::ControlCharacter);
    }
    if mode != Mode::SingleQuoted && value.contains('"') {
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
    // 書き出すときは引用符で囲むので、囲めない組み合わせを断る（読むときは、単一引用符の中も
    // 外もバックスラッシュがそのまま読まれ、閉じの引用符の直前のものは `scan` が断っている）。
    if mode == Mode::Write
        && (value.ends_with('\\') || (value.contains('\'') && value.contains('\\')))
    {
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

/// 読めない行の理由。値そのものは保持しない。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Problem {
    /// コメント・空行・代入のどれでもない。
    NotAssignment,
    /// 引用符が閉じていない。
    Unterminated,
    /// 閉じの引用符の直前にバックスラッシュがある。
    EscapedQuote,
    /// 閉じの引用符の後ろに、コメント以外の文字がある。
    TextAfterQuote,
    /// 単独の CR、または U+2028 / U+2029 がある。
    LineSeparator,
    /// `` ` `` で囲んだ値。
    Backtick,
    /// `"` で囲んだ値にバックスラッシュがある（`\n` を改行に変える読み手がある）。
    EscapeInDoubleQuotes,
    /// 引用符で囲まない値の `#` の直前に空白がない。
    Hash,
    /// 値が読み手で変わりうる。
    Value(Unsafe),
    /// 同じ名前の変数が前の行にもある。
    Duplicate,
    /// 変数名を、`serk run --env-file` と `serk://` の参照のフィールド名に使えない。
    Name,
    /// コメントの前に BOM や U+00A0 がある、または `=` を含むコメントを字下げしている（代入と読む読み手がある）。
    Comment,
    /// Next.js がファイルの値を使わない変数名（`constructor`、`__NEXT_PROCESSED_ENV` など）。
    IgnoredName,
    /// 引用符で囲まない値の前後に、空白とタブ以外の空白文字（U+FEFF を含む）がある。
    Whitespace,
    /// `=` のあとが空白だけ。
    BlankValue,
    /// `export` を付けた、引用符で囲まない空の値。
    ExportedEmpty,
    MissingLine,
    PartialMultiline,
    AmbiguousBoundary,
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotAssignment => f.write_str("`KEY=VALUE` の形ではない"),
            Self::Unterminated => f.write_str("引用符が閉じていない"),
            Self::EscapedQuote => f.write_str("閉じの引用符の直前にバックスラッシュがある"),
            Self::TextAfterQuote => f.write_str("閉じの引用符の後ろに文字がある"),
            Self::LineSeparator => f.write_str("単独の CR か U+2028 / U+2029 を含む"),
            Self::Backtick => f.write_str("値を `` ` `` で囲んでいる"),
            Self::EscapeInDoubleQuotes => f.write_str("`\"` で囲んだ値にバックスラッシュを含む"),
            Self::Hash => f.write_str("引用符で囲まない値に `#` を含む"),
            Self::Value(why) => write!(f, "値が{why}"),
            Self::Duplicate => f.write_str("同じ変数が前の行にもある"),
            Self::Name => f.write_str(
                "変数名に使えない文字を含む（使えるのは英字・数字・`_`。先頭に数字は使えない）",
            ),
            Self::IgnoredName => f.write_str("Next.js がファイルの値を使わない変数名"),
            Self::ExportedEmpty => {
                f.write_str("`export` を付けた、引用符の無い空の値（`''` で囲む）")
            }
            Self::MissingLine => f.write_str("除外する行がファイルにありません"),
            Self::PartialMultiline => {
                f.write_str("複数行の値は、代入の全行をまとめて除外してください")
            }
            Self::AmbiguousBoundary => {
                f.write_str("`=` のあとが空白だけなので、次の行との境界を確定できない")
            }
            Self::BlankValue => f.write_str("`=` のあとが空白だけ"),
            Self::Comment => f.write_str(
                "コメントの前に BOM や U+00A0 がある、または `=` を含むコメントを字下げしている",
            ),
            Self::Whitespace => {
                f.write_str("引用符で囲まない値の前後に、空白とタブ以外の空白文字を含む")
            }
        }
    }
}

/// 読めない行の番号（1 から）と理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseError {
    pub line: usize,
    pub problem: Problem,
}

impl std::fmt::Display for ParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} 行目: {}", self.line, self.problem)
    }
}

impl std::error::Error for ParseError {}

struct Entry<'a> {
    /// 代入でない行（コメントや空行）は `None`。
    key: Option<&'a str>,
    /// 代入の値（`=` のあとの空白を除いた所から、この代入の終わりまで。改行を含む）。
    value: Option<&'a str>,
    /// 代入が始まる行の番号（1 から）。
    line: usize,
    /// 改行を含む元の文字列。複数行の値は 1 つにまとめる。
    raw: &'a str,
}

fn key_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

pub(crate) fn parse_assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim_start_matches('\u{feff}').trim_start();
    let line = match line.strip_prefix("export") {
        // `export =1` は `export` という変数への代入。
        Some(rest) if rest.starts_with([' ', '\t']) && rest.trim_start().starts_with(key_char) => {
            rest.trim_start()
        }
        _ => line,
    };
    let end = line.find(|c: char| !key_char(c)).unwrap_or(line.len());
    let (key, rest) = line.split_at(end);
    let rest = rest.trim_start();
    let value = rest.strip_prefix('=').or_else(|| rest.strip_prefix(": "))?;
    (!key.is_empty()).then(|| (key, value.trim_start_matches([' ', '\t'])))
}

/// 読み手間で一致する代入形式と、export の有無を返す。
pub(crate) fn assignment_form(line: &str, key: &str) -> Option<bool> {
    let blank = [' ', '\t'];
    let starts_with_key = |head: &str| {
        head.strip_prefix(key)
            .is_some_and(|rest| rest.trim_start_matches(blank).starts_with('='))
    };
    let head = line.trim_start_matches(blank);
    if starts_with_key(head) {
        return Some(false);
    }
    let head = head.strip_prefix("export ")?.trim_start_matches(blank);
    starts_with_key(head).then_some(true)
}

/// 引用符で囲まない値の前後で、解釈が一致する空白は ASCII のスペースとタブだけ。
pub(crate) fn has_ambiguous_value_whitespace(value: &str) -> bool {
    let value = value.trim_matches([' ', '\t']);
    value.trim_matches(|c: char| c.is_whitespace() || c == '\u{feff}') != value
}

/// 値の前の空白しかない代入を判定する。
pub(crate) fn has_blank_value(line: &str, value: &str) -> bool {
    let line = line.trim_end_matches(['\r', '\n']);
    value.trim_end_matches(['\r', '\n']).is_empty() && line.ends_with([' ', '\t'])
}

/// 閉じの引用符を探す。見つかれば、その後ろの文字列を返す。
///
/// 直前がバックスラッシュの引用符は、そこで閉じる読み手と閉じない読み手があるので判定しない。
fn after_close(text: &str, quote: char) -> Result<Option<&str>, Problem> {
    match text.find(quote) {
        None => Ok(None),
        Some(at) if text[..at].ends_with('\\') => Err(Problem::EscapedQuote),
        Some(at) => Ok(Some(&text[at + 1..])),
    }
}

/// 除外する値は、バックスラッシュでエスケープされた引用符も値に含めて区切る。
fn after_unescaped_close(text: &str, quote: char) -> Option<&str> {
    let mut escaped = false;
    for (index, c) in text.char_indices() {
        if !escaped && c == quote {
            return Some(&text[index + 1..]);
        }
        escaped = !escaped && c == '\\';
    }
    None
}

/// 閉じの引用符の後ろに置けるのは、空白とコメントだけ。
fn require_end(rest: &str, problem: Problem) -> Result<(), Problem> {
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        Ok(())
    } else {
        Err(problem)
    }
}

/// 行をコメント・空行・代入に分ける。どれでもない行があるファイルは判定しない
/// （読み手によって、前後の行とつなげて代入とみなすことがある）。
fn scan<'a>(text: &'a str, skip: &BTreeSet<usize>) -> Result<Vec<Entry<'a>>, ParseError> {
    // 単独の CR や U+2028 / U+2029 を改行とみなす読み手がある。
    for (index, line) in text.split_inclusive('\n').enumerate() {
        let number = index + 1;
        let body = line.strip_suffix("\r\n").unwrap_or(line);
        if body.contains(['\r', '\u{2028}', '\u{2029}']) {
            return Err(ParseError {
                line: number,
                problem: Problem::LineSeparator,
            });
        }
    }
    let mut entries = Vec::new();
    let mut lines = text.split_inclusive('\n');
    let mut start = 0;
    let mut line_no = 0;
    while let Some(line) = lines.next() {
        line_no += 1;
        let first = line_no;
        let fail = |line, problem| ParseError { line, problem };
        let mut end = start + line.len();
        let assignment = parse_assignment(line);
        let excluded = skip.contains(&first);
        match assignment {
            None if excluded => {}
            None => require_end(line.trim_start_matches('\u{feff}'), Problem::NotAssignment)
                .map_err(|p| fail(line_no, p))?,
            Some((_, value)) => {
                if excluded && has_blank_value(line, value) && lines.clone().next().is_some() {
                    return Err(fail(first, Problem::AmbiguousBoundary));
                }
                let quote = value
                    .chars()
                    .next()
                    .filter(|c| matches!(c, '"' | '\'' | '`'));
                if let Some(quote) = quote {
                    let close = |value| {
                        if excluded {
                            Ok(after_unescaped_close(value, quote))
                        } else {
                            after_close(value, quote)
                        }
                    };
                    let mut rest = close(&value[1..]);
                    while matches!(rest, Ok(None)) {
                        let Some(next) = lines.next() else {
                            if excluded {
                                break;
                            }
                            return Err(fail(first, Problem::Unterminated));
                        };
                        line_no += 1;
                        end += next.len();
                        if excluded != skip.contains(&line_no) {
                            return Err(fail(first, Problem::PartialMultiline));
                        }
                        rest = close(next);
                    }
                    match rest {
                        Ok(Some(rest)) if !excluded => require_end(rest, Problem::TextAfterQuote)
                            .map_err(|problem| fail(line_no, problem))?,
                        Err(problem) => return Err(fail(line_no, problem)),
                        _ => {}
                    }
                }
            }
        }
        if excluded {
            start = end;
            continue;
        }
        entries.push(Entry {
            key: assignment.map(|(key, _)| key),
            // 値は行の末尾の部分なので、行の長さとの差から始まりの位置が分かる。
            value: assignment.map(|(_, value)| &text[start + line.len() - value.len()..end]),
            line: first,
            raw: &text[start..end],
        });
        start = end;
    }
    Ok(entries)
}

/// 代入の値を、どの読み手でも同じになる場合だけ取り出す。
///
/// `spaced` は、`=` と値のあいだに空白があったか（`A= # c` は空の値とコメントになる）。
fn entry_value(value: &str, spaced: bool) -> Result<Zeroizing<String>, Problem> {
    let value = match value.chars().next() {
        Some('`') => return Err(Problem::Backtick),
        Some(quote @ ('"' | '\'')) => {
            // `scan` が閉じの引用符を確かめている。
            let inner = &value[1..];
            let inner = &inner[..inner.find(quote).ok_or(Problem::Unterminated)?];
            // 閉じの引用符と改行・コメントのあいだに置けるのは、空白とタブだけ。
            let after = value[1 + inner.len() + 1..].trim_start_matches([' ', '\t']);
            if !(after.is_empty() || after.starts_with(['#', '\n']) || after.starts_with("\r\n")) {
                return Err(Problem::TextAfterQuote);
            }
            if quote == '"' && inner.contains('\\') {
                return Err(Problem::EscapeInDoubleQuotes);
            }
            // 引用符の中の改行（と単一引用符の中の `"`）は、どの読み手もそのまま読む。
            // CRLF は LF にして読む（単独の CR は `scan` が断っている）。
            let mode = if quote == '\'' {
                Mode::SingleQuoted
            } else {
                Mode::Write
            };
            let mut out = Zeroizing::new(String::with_capacity(inner.len()));
            for (i, line) in inner.split('\n').enumerate() {
                let line = line.strip_suffix('\r').unwrap_or(line);
                check(line, mode).map_err(Problem::Value)?;
                if i > 0 {
                    out.push('\n');
                }
                out.push_str(line);
            }
            return Ok(out);
        }
        _ => {
            let line = value.trim_end_matches(['\n', '\r']);
            // `A=` のあとが空白だけの行は、次の行を値とみなす読み手がある。
            if line.is_empty() && spaced {
                return Err(Problem::BlankValue);
            }
            let line = match line.find('#') {
                None => line,
                Some(0) if spaced => "",
                Some(at) if at > 0 && line[..at].ends_with([' ', '\t']) => &line[..at],
                Some(_) => return Err(Problem::Hash),
            };
            let line = line.trim_end_matches([' ', '\t']);
            // U+00A0 などを値から除く読み手と、残す読み手がある。
            if has_ambiguous_value_whitespace(line) {
                return Err(Problem::Whitespace);
            }
            check(line, Mode::Unquoted).map_err(Problem::Value)?;
            line
        }
    };
    Ok(Zeroizing::new(value.to_owned()))
}

/// 取り込んだ変数（名前と値）の並び。
pub type Vars = Vec<(String, Zeroizing<String>)>;

/// 取り込んだ変数（名前と値）と、代入が始まる行番号（1 から）の並び。
pub type VarsWithLines = Vec<(usize, String, Zeroizing<String>)>;

/// `.env` の内容から、変数をファイルの順に取り出す。
///
/// 読み手で解釈が割れる行が 1 つでもあれば、その行の番号と理由だけを返す（値は返さない）。
/// 選択された元の行番号の代入は読み飛ばす。複数行の代入の一部だけの除外は受け付けない。
/// 行の区切り（引用符の閉じ忘れなど）の誤りを先に調べ、無ければ最初の誤った代入を返す。
pub fn parse_skipping(text: &str, skip: &BTreeSet<usize>) -> Result<Vars, ParseError> {
    Ok(parse_skipping_lines(text, skip)?
        .into_iter()
        .map(|(_, key, value)| (key, value))
        .collect())
}

/// [`parse_skipping`] と同じ読み方をして、変数ごとに代入が始まる行番号も返す。
pub fn parse_skipping_lines(
    text: &str,
    skip: &BTreeSet<usize>,
) -> Result<VarsWithLines, ParseError> {
    if let Some(&line) = skip.last().filter(|&&line| line > text.lines().count()) {
        return Err(ParseError {
            line,
            problem: Problem::MissingLine,
        });
    }
    let mut vars: VarsWithLines = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for entry in scan(text, skip)? {
        let (Some(key), Some(value)) = (entry.key, entry.value) else {
            // コメントと空行の前に置けるのは、空白とタブだけ（ファイルの先頭の BOM は、
            // 代入と読まれうる `=` が無い行に限る）。
            let mut rest = entry.raw;
            if entry.line == 1 && !rest.contains('=') {
                rest = rest.trim_start_matches('\u{feff}');
            }
            let trimmed = rest.trim_start_matches([' ', '\t']);
            // 字下げしたコメントの `# A=1` を代入と読む読み手がある。
            let indented = trimmed.len() != rest.len() && trimmed.contains('=');
            let rest = trimmed;
            if indented
                || !(rest.is_empty() || rest.starts_with(['#', '\n']) || rest.starts_with("\r\n"))
            {
                return Err(ParseError {
                    line: entry.line,
                    problem: Problem::Comment,
                });
            }
            continue;
        };
        let fail = |problem| ParseError {
            line: entry.line,
            problem,
        };
        // `KEY: VALUE` と、タブで区切った `export` は、変数を作らない読み手や名前を変える読み手がある。
        // BOM や U+00A0 を名前に含める読み手もあるので、名前の前後は空白とタブだけを認める。
        let exported =
            assignment_form(entry.raw, key).ok_or_else(|| fail(Problem::NotAssignment))?;
        // `serk run --env-file` で、同じ名前のまま参照に置き換えられる名前だけを受ける。
        if !crate::manifest::is_var_name(key)
            || crate::uri::validate_segment(crate::uri::Segment::Field, key).is_err()
        {
            return Err(fail(Problem::Name));
        }
        // `@next/env` は、オブジェクトが元から持つ名前の変数を設定せず、処理済みの印は自分で書く。
        const IGNORED: [&str; 13] = [
            "__NEXT_PROCESSED_ENV",
            "__proto__",
            "__defineGetter__",
            "__defineSetter__",
            "__lookupGetter__",
            "__lookupSetter__",
            "constructor",
            "hasOwnProperty",
            "isPrototypeOf",
            "propertyIsEnumerable",
            "toLocaleString",
            "toString",
            "valueOf",
        ];
        if IGNORED.contains(&key) {
            return Err(fail(Problem::IgnoredName));
        }
        if !seen.insert(key) {
            return Err(fail(Problem::Duplicate));
        }
        let at = entry.raw.len() - value.len();
        let spaced = entry.raw[..at].ends_with([' ', '\t']);
        let quoted = value.starts_with(['"', '\'']);
        let value = entry_value(value, spaced).map_err(fail)?;
        // `export A=` を `export A` という名前で読む読み手がある（`export A=''` は同じに読まれる）。
        if exported && !quoted && value.is_empty() {
            return Err(fail(Problem::ExportedEmpty));
        }
        vars.push((entry.line, key.to_owned(), value));
    }
    Ok(vars)
}

/// 既存の内容に `name` の代入があるかを返す。
pub fn contains_key(text: &str, name: &str) -> Result<bool, Unparseable> {
    Ok(scan(text, &Default::default())
        .map_err(|_| Unparseable)?
        .iter()
        .any(|e| e.key == Some(name)))
}

#[derive(Debug)]
pub enum MergeError {
    Unparseable,
    Rejected(Rejected),
}

/// `vars` の行だけを差し替え、ほかの行はそのまま残す。無い変数は末尾に足す。
pub fn merge(existing: &str, vars: &[(&str, &str)]) -> Result<Zeroizing<String>, MergeError> {
    check_all(vars).map_err(MergeError::Rejected)?;
    let entries = scan(existing, &Default::default()).map_err(|_| MergeError::Unparseable)?;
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

    fn parse(text: &str) -> Result<Vars, ParseError> {
        parse_skipping(text, &Default::default())
    }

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

    fn parsed(text: &str) -> Vec<(String, String)> {
        parse(text)
            .unwrap()
            .into_iter()
            .map(|(k, v)| (k, v.as_str().to_owned()))
            .collect()
    }

    #[test]
    fn parse_reads_values_that_all_readers_agree_on() {
        let text = "\u{feff}# comment\r\n\r\nexport A=plain value  # c\r\nB='single # kept'\n\
                    C=\"double\" # c\nD=\nE=''\nF= # unset\nG=a\\b\nH=it's\nDIR=C:\\data\\\nexport =ok\nexport  X=''\n\
                    KEY='-----BEGIN-----\nabc\n-----END-----'\nBS='a\\\nb'\nCERT=\"-----BEGIN-----\nabc\n-----END-----\"\nJSON='{\"a\":1}'\n";
        assert_eq!(
            parsed(text),
            [
                ("A", "plain value"),
                ("B", "single # kept"),
                ("C", "double"),
                ("D", ""),
                ("E", ""),
                ("F", ""),
                ("G", "a\\b"),
                ("H", "it's"),
                ("DIR", "C:\\data\\"),
                ("export", "ok"),
                ("X", ""),
                ("KEY", "-----BEGIN-----\nabc\n-----END-----"),
                ("BS", "a\\\nb"),
                ("CERT", "-----BEGIN-----\nabc\n-----END-----"),
                ("JSON", "{\"a\":1}"),
            ]
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }

    #[test]
    fn parse_reads_crlf_inside_quotes_as_lf() {
        let text = "A='x\r\ny'\r\nB=\"p\r\nq\"\r\n";
        assert_eq!(
            parsed(text),
            [("A", "x\ny"), ("B", "p\nq")].map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }

    #[test]
    fn rendered_files_parse_back_to_the_same_values() {
        let vars = [("A", "abc # x"), ("B", "it's"), ("C", r"a\nb"), ("D", "")];
        let out = render(&vars).unwrap();
        assert_eq!(
            parsed(&out),
            vars.map(|(k, v)| (k.to_owned(), v.to_owned()))
        );
    }

    #[test]
    fn parse_skipping_lines_reports_the_line_of_each_assignment() {
        let text = "# c\nA=1\nBLOCK='multi\nline'\nB=2\n";
        let vars = parse_skipping_lines(text, &Default::default()).unwrap();
        let lines: Vec<(usize, &str)> = vars
            .iter()
            .map(|(line, key, _)| (*line, key.as_str()))
            .collect();
        // 複数行の値は、代入が始まる行を指す。
        assert_eq!(lines, [(2, "A"), (3, "BLOCK"), (5, "B")]);
    }

    #[test]
    fn skips_selected_original_lines_and_reports_the_next_error_safely() {
        let text = "GOOD=kept\r\nBAD=token#private\r\nGOOD=duplicate-private\r\nOTHER=ok\r\n";
        let err = parse_skipping(text, &[2].into()).unwrap_err();
        assert_eq!(
            err,
            ParseError {
                line: 3,
                problem: Problem::Duplicate
            }
        );
        assert!(!err.to_string().contains("private"));
        let vars = parse_skipping(text, &[2, 3].into()).unwrap();
        assert_eq!(
            vars.iter()
                .map(|(key, value)| (key.as_str(), value.as_str()))
                .collect::<Vec<_>>(),
            [("GOOD", "kept"), ("OTHER", "ok")]
        );
        assert_eq!(
            parse_skipping(text, &[5].into()).unwrap_err().problem,
            Problem::MissingLine
        );
    }

    #[test]
    fn skipping_a_multiline_value_requires_its_complete_range() {
        let text = "GOOD=kept\nBLOCK='open\nINSIDE=private\n'\nOTHER=ok\n";
        for skip in [[2], [3], [4]] {
            assert_eq!(
                parse_skipping(text, &skip.into()).unwrap_err().problem,
                Problem::PartialMultiline
            );
        }
        let vars = parse_skipping(text, &[2, 3, 4].into()).unwrap();
        assert_eq!(
            vars.iter().map(|(key, _)| key.as_str()).collect::<Vec<_>>(),
            ["GOOD", "OTHER"]
        );
        let text = "GOOD=kept\nBLOCK='open\nINSIDE=private\n";
        assert_eq!(
            parse_skipping(text, &[2].into()).unwrap_err().problem,
            Problem::PartialMultiline
        );
        assert!(parse_skipping(text, &[2, 3].into()).is_ok());
    }

    #[test]
    fn excluded_quoted_lines_do_not_consume_later_assignments() {
        let text = "BAD=\"token\\\"dummy\"\nKEEP=ok\n";
        let vars = parse_skipping(text, &[1].into()).unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].0, "KEEP");
    }

    #[test]
    fn excluding_blank_value_refuses_an_ambiguous_following_line() {
        for text in ["BAD=  \nKEEP=ok\n", "BAD=\t\r\nKEEP=ok\r\n"] {
            let err = parse_skipping(text, &[1].into()).unwrap_err();
            assert_eq!(
                err,
                ParseError {
                    line: 1,
                    problem: Problem::AmbiguousBoundary
                }
            );
        }
        assert!(parse_skipping("KEEP=ok\nBAD=  \n", &[2].into()).is_ok());
    }

    #[test]
    fn excluded_quoted_value_closes_after_even_backslashes() {
        let text = concat!(r#"BAD="value\\""#, "\nKEEP=ok\n");
        let vars = parse_skipping(text, &[1].into()).unwrap();
        assert_eq!(vars.len(), 1);
        assert_eq!(vars[0].0, "KEEP");
    }

    #[test]
    fn ambiguous_line_endings_are_rejected_even_on_excluded_lines() {
        let text = "BAD=a\rBLOCK='opening\nINSIDE=private\n# closing'\n";
        assert_eq!(
            parse_skipping(text, &[1].into()).unwrap_err(),
            ParseError {
                line: 1,
                problem: Problem::LineSeparator
            },
        );
    }

    #[test]
    fn parse_reports_the_line_and_reason_without_the_value() {
        let cases = [
            ("A=1\nB=\"SECRETVALUE\nC=2\n", 2, Problem::Unterminated),
            (
                "A=1\nnot an assignment SECRETVALUE\n",
                2,
                Problem::NotAssignment,
            ),
            ("A=\"SECRETVALUE\\\"\nB=1\"\n", 1, Problem::EscapedQuote),
            ("A=\"x\nSECRETVALUE\" junk\n", 2, Problem::TextAfterQuote),
            ("A=1\nB=SECRET\rVALUE\n", 2, Problem::LineSeparator),
            ("A=`SECRETVALUE`\n", 1, Problem::Backtick),
            ("A=\"SECRET\\nVALUE\"\n", 1, Problem::EscapeInDoubleQuotes),
            ("A=SECRET#VALUE\n", 1, Problem::Hash),
            ("A=#SECRETVALUE\n", 1, Problem::Hash),
            ("A=pre$SECRETVALUE\n", 1, Problem::Value(Unsafe::Expansion)),
            ("A=\"SECRET\rVALUE\"\n", 1, Problem::LineSeparator),
            (
                "A='SECRET\r\n$VALUE'\n",
                1,
                Problem::Value(Unsafe::Expansion),
            ),
            ("A='SECRET\n$VALUE'\n", 1, Problem::Value(Unsafe::Expansion)),
            ("A=SECRET\"VALUE\n", 1, Problem::Value(Unsafe::DoubleQuote)),
            ("A=  \nB=SECRETVALUE\n", 1, Problem::BlankValue),
            ("A=SECRETVALUE\u{feff}\n", 1, Problem::Whitespace),
            ("A='SECRETVALUE'\u{85}\n", 1, Problem::TextAfterQuote),
            ("A='SECRET\\VALUE\\'\n", 1, Problem::EscapedQuote),
            ("A: SECRETVALUE\n", 1, Problem::NotAssignment),
            ("export\tA=SECRETVALUE\n", 1, Problem::NotAssignment),
            ("# c\n\u{feff}A=SECRETVALUE\n", 2, Problem::NotAssignment),
            ("A\u{a0}=SECRETVALUE\n", 1, Problem::NotAssignment),
            ("\u{a0}A=SECRETVALUE\n", 1, Problem::NotAssignment),
            ("A=SECRETVALUE\u{a0}\n", 1, Problem::Whitespace),
            ("A=\u{a0}SECRETVALUE\n", 1, Problem::Whitespace),
            ("constructor=SECRETVALUE\n", 1, Problem::IgnoredName),
            (
                "__NEXT_PROCESSED_ENV=SECRETVALUE\n",
                1,
                Problem::IgnoredName,
            ),
            ("A=SECRETVALUE\nexport B=\n", 2, Problem::ExportedEmpty),
            ("A=SECRETVALUE\nexport B= # c\n", 2, Problem::ExportedEmpty),
            ("A=1\n\nA=SECRETVALUE\n", 3, Problem::Duplicate),
            ("..=SECRETVALUE\n", 1, Problem::Name),
            ("APP.TOKEN=SECRETVALUE\n", 1, Problem::Name),
            ("APP-TOKEN=SECRETVALUE\n", 1, Problem::Name),
            ("1A=SECRETVALUE\n", 1, Problem::Name),
            ("A=1\n\u{a0}# B=SECRETVALUE\n", 2, Problem::Comment),
            ("A=1\n\u{feff}# B=SECRETVALUE\n", 2, Problem::Comment),
            ("\u{feff}# B=SECRETVALUE\n", 1, Problem::Comment),
            ("A='x'\n  # B=SECRETVALUE\n", 2, Problem::Comment),
        ];
        for (text, line, problem) in cases {
            let err = parse(text).unwrap_err();
            assert_eq!(err, ParseError { line, problem }, "{text:?}");
            let shown = format!("{err} {err:?}");
            assert!(!shown.contains("SECRET"), "{shown}");
            assert!(shown.contains(&format!("{line} 行目")), "{shown}");
        }
    }
}
