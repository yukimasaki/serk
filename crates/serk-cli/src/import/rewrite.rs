//! `serk import rewrite-refs`：対応表（`serk import 1password --ref-map`）を使って、ファイルの `op://` の
//! 参照を `serk://` の参照に置き換える（#214）。
//!
//! ## 置き換える場所
//!
//! 1Password CLI が参照として読む場所と同じ 2 つだけを見る。
//!
//! - `.env` の値：`KEY=op://…`、`export KEY=op://…`、引用符で囲んだ値（`"op://…"`・`'op://…'`）。
//!   行は `serk run --env-file` と同じ関数（[`crate::exec::env_line`]）で読み、`serk run` が読めない行は
//!   置き換えない。値は行の終わりまでなので、行末にコメントのある行も置き換えずに残す
//! - テンプレートの `{{ op://… }}`（中の前後の空白は残す）。`.env.tpl`・`.env.template`・
//!   `.env.example` のように、名前がテンプレートを表すファイルは、`.env.` で始まっていても
//!   テンプレートとして読む（`.env` の値の厳しい読み方はしない）
//!
//! その場所の参照が、対応表の左の列と 1 文字も違わずに同じときだけ置き換える（大文字と小文字も
//! 区別する。Unicode の正規化はしない）。ほかの場所の `op://` は置き換えない。
//!
//! ## 出すもの
//!
//! ファイルごとに、置き換えた件数と、置き換えたあとも `op://` を含む行の番号を出す。
//! JSON には参照として認識できた文字列と、置き換え対象外の理由も出す。値や行の全文は出さない。
//!
//! ## 書き込み
//!
//! 出力先のディレクトリにロックを取り、名前の無いファイルに書いてから置き換える（[`SecretFile`]）。
//! 権限は元のファイルのままにする。シンボリックリンク・通常でないファイル・ほかのユーザーのファイル・
//! ハードリンクのあるファイル・所有者以外に権限のあるファイルは書き換えない（`--dry-run` でも同じ検査を
//! 行い、ロックや後片付けはしない）。読んでから書くまでに変わっていれば書かない。読んだ中身と
//! 書く中身はゼロ化する領域に置く。

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use anyhow::Context as _;
use zeroize::Zeroizing;

use crate::output::SecretFile;
use crate::uri::SecretRef;

const OP_SCHEME: &[u8] = b"op://";

/// 対応表のファイルを読む（大きさは取り込みの書き出しと同じ上限まで）。
fn read_map(path: &Path) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let meta = std::fs::metadata(path)
        .with_context(|| format!("対応表を読めません: {}", path.display()))?;
    anyhow::ensure!(
        meta.is_file(),
        "対応表がファイルではありません: {}",
        path.display()
    );
    anyhow::ensure!(
        meta.len() <= super::MAX_EXPORT,
        "対応表が大きすぎます（{} MiB まで）: {}",
        super::MAX_EXPORT / 1024 / 1024,
        path.display()
    );
    crate::output::read_secret_file(path)
        .with_context(|| format!("対応表を読めません: {}", path.display()))?
        .with_context(|| format!("対応表がありません: {}", path.display()))
}

/// 対応表（1 行に `<op://…>\t<serk://…>`）を読む。誤りは行の番号だけを出す。
fn parse_map(text: &[u8]) -> anyhow::Result<HashMap<&[u8], &[u8]>> {
    let mut map: HashMap<&[u8], &[u8]> = HashMap::new();
    for (i, line) in text.split(|b| *b == b'\n').enumerate() {
        let n = i + 1;
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let bad =
            || anyhow::anyhow!("対応表の {n} 行目が `op://…<タブ>serk://…` の形ではありません");
        let tab = line.iter().position(|b| *b == b'\t').ok_or_else(bad)?;
        let (from, to) = (&line[..tab], &line[tab + 1..]);
        anyhow::ensure!(
            from.starts_with(OP_SCHEME) && from.len() > OP_SCHEME.len(),
            bad()
        );
        let to_text = std::str::from_utf8(to).map_err(|_| bad())?;
        anyhow::ensure!(to_text.parse::<SecretRef>().is_ok(), bad());
        match map.get(from) {
            Some(prev) if *prev != to => anyhow::bail!(
                "対応表の {n} 行目の op:// の参照は、前の行で別の serk:// の参照に対応しています"
            ),
            Some(_) => {}
            None => {
                map.insert(from, to);
            }
        }
    }
    Ok(map)
}

/// 置き換えた結果（中身は持たない）。
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Counts {
    pub replaced: usize,
    /// 置き換えたあとも `op://` を含む行の番号（1 から）。
    pub remaining: Vec<usize>,
    details: Vec<RemainingLine>,
}

#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct RemainingLine {
    line: usize,
    references: Vec<String>,
    reason: &'static str,
}

/// 置き換える箇所（バイトの位置）と、置き換えたあとの参照。
struct Span<'m> {
    start: usize,
    end: usize,
    to: &'m [u8],
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn trim(s: &[u8]) -> (usize, usize) {
    let start = s.iter().position(|b| !is_space(*b)).unwrap_or(s.len());
    let end = s
        .iter()
        .rposition(|b| !is_space(*b))
        .map_or(start, |e| e + 1);
    (start, end.max(start))
}

/// `.env` の行の値の、行の中での位置（`serk run --env-file` と同じ読み方。読めない行は `None`）。
fn env_value(line: &[u8]) -> Option<(usize, usize)> {
    let line = std::str::from_utf8(line).ok()?;
    let (_, range) = crate::exec::env_line(line).ok()??;
    Some((range.start, range.end))
}

/// JSON に出す参照は、対応する位置にあり、既知の参照構文に合うものに限る。
fn reportable_reference(candidate: &[u8]) -> Option<&str> {
    let reference = std::str::from_utf8(candidate).ok()?;
    let body = reference.strip_prefix("op://")?;
    let path = match body.split_once('?') {
        Some((path, query)) => {
            let known_attribute = query
                .strip_prefix("attribute=")
                .or_else(|| query.strip_prefix("attr="))
                .is_some_and(|attribute| {
                    matches!(
                        attribute,
                        "type" | "value" | "id" | "purpose" | "otp" | "content" | "size" | "name"
                    )
                });
            if query != "ssh-format=openssh" && !known_attribute {
                return None;
            }
            path
        }
        None => body,
    };
    let mut count = 0;
    for segment in path.split('/') {
        if segment.is_empty()
            || segment.trim() != segment
            || !segment
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' '))
        {
            return None;
        }
        count += 1;
    }
    (3..=4).contains(&count).then_some(reference)
}

fn remaining_line(
    line: &[u8],
    number: usize,
    uncertain_boundary: bool,
    is_env_file: bool,
) -> RemainingLine {
    if uncertain_boundary {
        return RemainingLine {
            line: number,
            references: Vec::new(),
            reason: "値の境界を確定できない",
        };
    }
    let mut references = Vec::new();
    let value = env_value(line).map(|(start, end)| {
        let quoted = start > 0 && matches!(line[start - 1], b'"' | b'\'');
        (&line[start..end], quoted)
    });
    if let Some(reference) = value.and_then(|(value, _)| reportable_reference(value)) {
        references.push(reference.to_owned());
    }
    let comment_after_ref = value.is_some_and(|(value, quoted)| {
        if quoted {
            return false;
        }
        std::str::from_utf8(value).ok().is_some_and(|value| {
            value.split_once('#').is_some_and(|(before, _)| {
                if !before.ends_with([' ', '\t', '"', '\'']) {
                    return false;
                }
                let before = before.trim_end();
                let candidate = ['"', '\'']
                    .iter()
                    .find_map(|q| before.strip_prefix(*q)?.strip_suffix(*q))
                    .unwrap_or(before);
                reportable_reference(candidate.as_bytes()).is_some()
            })
        })
    });
    if !is_env_file && !line.trim_ascii_start().starts_with(b"#") {
        // テンプレートと代入が混在するファイルでも、コメント部は候補に含めない。
        let template = line.split(|byte| *byte == b'#').next().unwrap_or_default();
        for (start, end) in template_bodies(template) {
            if let Some(reference) = reportable_reference(&line[start..end]) {
                references.push(reference.to_owned());
            }
        }
    }
    let reason = if comment_after_ref {
        "値の後ろにコメントがある"
    } else if references.is_empty() {
        "置き換え対象の位置または参照の形式に該当しない"
    } else {
        "対応表に無い参照がある"
    };
    RemainingLine {
        line: number,
        references,
        reason,
    }
}

/// 参照の候補を表示する前に値の境界を確認する。
/// 不正な閉じ引用符などで境界が不明になった場合は、後続行でも候補を表示しない。
#[derive(Default)]
enum ValueBoundary {
    #[default]
    BetweenEntries,
    Quoted(char),
    Unknown,
}

impl ValueBoundary {
    fn scan_line(&mut self, line: &[u8], is_env_file: bool) -> bool {
        if matches!(self, Self::Unknown) {
            return false;
        }
        let Ok(line) = std::str::from_utf8(line) else {
            *self = Self::Unknown;
            return false;
        };
        if line.contains(['\r', '\u{2028}', '\u{2029}']) {
            *self = Self::Unknown;
            return false;
        }
        if let Self::Quoted(quote) = *self {
            *self = Self::quoted_body(line, quote);
            return false;
        }
        let head = line.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        if head.is_empty() {
            return true;
        }
        if head.starts_with('#') {
            // 字下げされたコメント内の `=` を代入とみなす読み手がある。
            if head.len() != line.len() && head.contains('=') {
                *self = Self::Unknown;
                return false;
            }
            return true;
        }
        if let Some((key, value)) = crate::dotenv::parse_assignment(head) {
            if crate::dotenv::has_blank_value(line, value)
                || crate::dotenv::has_ambiguous_value_whitespace(value)
            {
                *self = Self::Unknown;
                return false;
            }
            if let Some(quote @ ('"' | '\'' | '`')) = value.chars().next() {
                *self = Self::quoted_body(&value[1..], quote);
            }
            let assignment_prefix = &head[..head.len() - value.len()];
            if (is_env_file
                || assignment_prefix.contains('=')
                || !matches!(self, Self::BetweenEntries))
                && (crate::dotenv::assignment_form(line, key).is_none()
                    || !crate::manifest::is_var_name(key))
            {
                *self = Self::Unknown;
                return false;
            }
            return matches!(self, Self::BetweenEntries);
        }
        let body = line.split_once('#').map_or(line, |(body, _)| body);
        if is_env_file
            || body.contains(['\u{feff}', '\0'])
            || ['"', '\'', '`']
                .iter()
                .any(|&quote| !body.matches(quote).count().is_multiple_of(2))
            || body
                .as_bytes()
                .windows(2)
                .any(|pair| pair[0] == b'\\' && matches!(pair[1], b'"' | b'\'' | b'`'))
        {
            *self = Self::Unknown;
            return false;
        }
        true
    }

    fn quoted_body(body: &str, quote: char) -> Self {
        let Some(end) = body.find(quote) else {
            return Self::Quoted(quote);
        };
        let tail = body[end + 1..].trim_start_matches([' ', '\t']);
        if body[..end].ends_with('\\') || !(tail.is_empty() || tail.starts_with('#')) {
            return Self::Unknown;
        }
        Self::BetweenEntries
    }
}

/// 重なった `{{` も調べる。
fn template_bodies(line: &[u8]) -> impl Iterator<Item = (usize, usize)> + '_ {
    let mut from = 0;
    let mut body_end = 0;
    std::iter::from_fn(move || {
        let open = from + find(&line[from..], b"{{")?;
        let body_start = open + 2;
        if body_end < body_start {
            body_end = body_start + find(&line[body_start..], b"}}")?;
        }
        let (start, end) = trim(&line[body_start..body_end]);
        from = open + 1;
        Some((body_start + start, body_start + end))
    })
}

/// 1 行の中の置き換える箇所を探す。
fn find_in_line<'m>(
    line: &[u8],
    offset: usize,
    map: &HashMap<&[u8], &'m [u8]>,
    out: &mut Vec<Span<'m>>,
) {
    let first = out.len();
    if let Some((s, e)) = env_value(line) {
        let candidate = &line[s..e];
        if candidate.starts_with(OP_SCHEME) {
            if let Some(to) = map.get(candidate) {
                out.push(Span {
                    start: offset + s,
                    end: offset + e,
                    to,
                });
            }
        }
    }
    for (s, e) in template_bodies(line) {
        let candidate = &line[s..e];
        let (start, end) = (offset + s, offset + e);
        let overlaps = out[first..]
            .iter()
            .any(|sp| start < sp.end && sp.start < end);
        if !overlaps && candidate.starts_with(OP_SCHEME) {
            if let Some(to) = map.get(candidate) {
                out.push(Span { start, end, to });
            }
        }
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn line_body(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\r\n")
        .or_else(|| line.strip_suffix(b"\n"))
        .unwrap_or(line)
}

/// 中身の参照を置き換える。置き換える箇所が無ければ、中身は `None`。
pub(crate) fn rewrite(
    content: &[u8],
    map: &HashMap<&[u8], &[u8]>,
    is_env_file: bool,
) -> (Option<Zeroizing<Vec<u8>>>, Counts) {
    let mut spans = Vec::new();
    let mut offset = 0;
    for line in content.split(|b| *b == b'\n') {
        let body = line.strip_suffix(b"\r").unwrap_or(line);
        find_in_line(body, offset, map, &mut spans);
        offset += line.len() + 1;
    }
    spans.sort_by_key(|s| s.start);
    let replaced = spans.len();
    let out = if spans.is_empty() {
        None
    } else {
        // 確保し直しで平文の写しを残さないよう、先に長さを決める。
        let len = spans
            .iter()
            .fold(content.len(), |n, s| n - (s.end - s.start) + s.to.len());
        let mut out = Zeroizing::new(Vec::with_capacity(len));
        let mut at = 0;
        for s in &spans {
            out.extend_from_slice(&content[at..s.start]);
            out.extend_from_slice(s.to);
            at = s.end;
        }
        out.extend_from_slice(&content[at..]);
        Some(out)
    };
    let after: &[u8] = out.as_deref().map_or(content, |o| o.as_slice());
    let mut boundary = ValueBoundary::default();
    let mut original_boundary = ValueBoundary::default();
    let details: Vec<_> = after
        .split_inclusive(|b| *b == b'\n')
        .zip(content.split_inclusive(|b| *b == b'\n'))
        .enumerate()
        .filter_map(|(index, (line, original))| {
            let body = line_body(line);
            let was_certain = original_boundary.scan_line(line_body(original), is_env_file);
            let is_certain = boundary.scan_line(body, is_env_file);
            find(body, OP_SCHEME)
                .map(|_| remaining_line(body, index + 1, !(was_certain && is_certain), is_env_file))
        })
        .collect();
    (
        out,
        Counts {
            replaced,
            remaining: details.iter().map(|detail| detail.line).collect(),
            details,
        },
    )
}

/// 1 つのファイルの結果。
pub(crate) struct FileResult {
    pub path: PathBuf,
    pub counts: Counts,
    /// 書き換えたか（`--dry-run` と、置き換える箇所が無いときは書かない）。
    pub written: bool,
    pub error: Option<anyhow::Error>,
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// テンプレートとして読む名前の末尾（1Password の `op inject` の `.env.tpl` など）。
const TEMPLATE_SUFFIXES: &[&str] = &[".tpl", ".template", ".example"];

/// `.env` の値として読むファイルか（名前が `.env` か `.env.<…>`）。
///
/// `.env.tpl`・`.env.template`・`.env.example` のように、名前がテンプレートを表すファイルは、
/// `{{ op://… }}` が構文なので、`.env.` で始まっていてもテンプレートとして読む。
fn is_env_file(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| {
            (name.ends_with(".env") || name.starts_with(".env."))
                && !TEMPLATE_SUFFIXES
                    .iter()
                    .any(|suffix| name.ends_with(suffix))
        })
}

fn rewrite_file(
    path: &Path,
    map: &HashMap<&[u8], &[u8]>,
    dry_run: bool,
) -> anyhow::Result<(Counts, bool)> {
    let too_large = |len: u64| {
        anyhow::ensure!(
            len <= super::MAX_EXPORT,
            "{} が大きすぎます（{} MiB まで）",
            path.display(),
            super::MAX_EXPORT / 1024 / 1024
        );
        Ok(())
    };
    let is_env_file = is_env_file(path);
    // 読む前に大きさを確かめる（`--dry-run` でも同じ）。
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        too_large(meta.len())?;
    }
    if dry_run {
        let existing = crate::output::read_existing_unlocked(path)
            .map_err(anyhow::Error::new)?
            .with_context(|| format!("{} がありません", path.display()))?;
        // 確かめたあとに大きくなっていれば、置き換えない。
        too_large(u64::try_from(existing.content.len()).unwrap_or(u64::MAX))?;
        let (_, counts) = rewrite(&existing.content, map, is_env_file);
        return Ok((counts, false));
    }
    let file = SecretFile::lock(path).map_err(anyhow::Error::new)?;
    let existing = file
        .read_existing()
        .map_err(anyhow::Error::new)?
        .with_context(|| format!("{} がありません", path.display()))?;
    too_large(u64::try_from(existing.content.len()).unwrap_or(u64::MAX))?;
    let (out, counts) = rewrite(&existing.content, map, is_env_file);
    let written = match out {
        Some(out) => {
            file.replace_existing(&out, &existing)
                .map_err(anyhow::Error::new)?;
            true
        }
        None => false,
    };
    Ok((counts, written))
}

/// ファイルを順に書き換える。1 つのファイルで止まっても、ほかのファイルは続ける。
pub(crate) fn rewrite_files(
    files: &[PathBuf],
    ref_map: Option<&Path>,
    replacements: &[String],
    dry_run: bool,
) -> anyhow::Result<Vec<FileResult>> {
    let text = ref_map.map(read_map).transpose()?.unwrap_or_default();
    let mut map = parse_map(&text)?;
    for (index, replacement) in replacements.iter().enumerate() {
        let number = index + 1;
        let bad = || {
            anyhow::anyhow!("--replace の {number} 件目は `op://…=serk://…` の形で指定してください")
        };
        let (from, to) = replacement.rsplit_once('=').ok_or_else(bad)?;
        anyhow::ensure!(
            reportable_reference(from.as_bytes()).is_some() && to.parse::<SecretRef>().is_ok(),
            bad()
        );
        if let Some(previous) = map.insert(from.as_bytes(), to.as_bytes()) {
            anyhow::ensure!(
                previous == to.as_bytes(),
                "--replace の {number} 件目の参照には異なる置き換え先が指定されています"
            );
        }
    }
    let mut results = Vec::new();
    for path in files {
        let outcome = if ref_map.is_some_and(|map| same_file(path, map)) {
            Err(anyhow::anyhow!(
                "{} は対応表なので書き換えません",
                path.display()
            ))
        } else {
            rewrite_file(path, &map, dry_run)
        };
        results.push(match outcome {
            Ok((counts, written)) => FileResult {
                path: path.clone(),
                counts,
                written,
                error: None,
            },
            Err(error) => FileResult {
                path: path.clone(),
                counts: Counts::default(),
                written: false,
                error: Some(error),
            },
        });
    }
    Ok(results)
}

fn lines(list: &[usize]) -> String {
    list.iter()
        .map(usize::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

pub(crate) fn results_json(results: &[FileResult], dry_run: bool) -> serde_json::Value {
    serde_json::json!({
        "dry_run": dry_run,
        "replaced": results.iter().map(|r| r.counts.replaced).sum::<usize>(),
        "remaining": results.iter().map(|r| r.counts.remaining.len()).sum::<usize>(),
        "files": results.iter().map(|r| serde_json::json!({
            "path": r.path.display().to_string(),
            "replaced": r.counts.replaced,
            "remaining": r.counts.remaining.len(),
            "remaining_lines": r.counts.remaining,
            "remaining_details": r.counts.details,
            "written": r.written,
            "error": r.error.as_ref().map(|e| format!("{e:#}")),
        })).collect::<Vec<_>>(),
    })
}

/// ファイルの参照を、対応表と追加指定に従って置き換える。
///
/// 書き換えられなかったファイルがあるか、`op://` が残っていれば、結果を出したあとに誤りを返す。
pub fn rewrite_refs(
    files: &[PathBuf],
    ref_map: Option<&Path>,
    replacements: &[String],
    dry_run: bool,
    json: bool,
) -> anyhow::Result<()> {
    let results = rewrite_files(files, ref_map, replacements, dry_run)?;
    if json {
        println!("{}", results_json(&results, dry_run));
    } else {
        for r in &results {
            let name = r.path.display();
            if let Some(e) = &r.error {
                println!("{name}: 書き換えられません（{e:#}）");
                continue;
            }
            if dry_run {
                println!("{name}: 置き換え {} 件（--dry-run）", r.counts.replaced);
            } else {
                println!("{name}: 置き換え {} 件", r.counts.replaced);
            }
            if !r.counts.remaining.is_empty() {
                println!("  op:// が残っている行: {}", lines(&r.counts.remaining));
            }
        }
    }
    let failed = results.iter().filter(|r| r.error.is_some()).count();
    let remaining: usize = results.iter().map(|r| r.counts.remaining.len()).sum();
    anyhow::ensure!(
        failed == 0,
        "{failed} 件のファイルを書き換えられませんでした"
    );
    anyhow::ensure!(
        remaining == 0,
        "op:// の参照が {remaining} 行に残っています（対応表に無い参照）"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "op://Dev/Stripe/secret key\tserk://dev/Stripe/secret-key\n\
                       op://Dev/Db/password\tserk://dev/Db/password\n\
                       op://Dev/Deploy/private key?ssh-format=openssh\tserk://dev/Deploy/private_key\n\
                       op://Dev/Deploy/private key\tserk://dev/Deploy/private_key\n";

    fn run(content: &str) -> (String, Counts) {
        let map = parse_map(MAP.as_bytes()).unwrap();
        let (out, counts) = rewrite(content.as_bytes(), &map, false);
        let out = out.map_or_else(
            || content.to_owned(),
            |o| String::from_utf8(o.to_vec()).unwrap(),
        );
        (out, counts)
    }

    #[test]
    fn rewrites_env_values_exactly() {
        let (out, c) = run(concat!(
            "STRIPE=op://Dev/Stripe/secret key\n",
            "export DB = \"op://Dev/Db/password\"  \n",
            "SINGLE='op://Dev/Db/password'\r\n",
            "SSH=op://Dev/Deploy/private key\n",
            "SSH2=op://Dev/Deploy/private key?ssh-format=openssh\n",
            "TOKEN=dummy-token-value\n",
        ));
        assert_eq!(
            out,
            concat!(
                "STRIPE=serk://dev/Stripe/secret-key\n",
                "export DB = \"serk://dev/Db/password\"  \n",
                "SINGLE='serk://dev/Db/password'\r\n",
                "SSH=serk://dev/Deploy/private_key\n",
                "SSH2=serk://dev/Deploy/private_key\n",
                "TOKEN=dummy-token-value\n",
            )
        );
        assert_eq!(c.replaced, 5);
        assert!(c.remaining.is_empty());
    }

    /// 置き換えた行は、`serk run --env-file` の読み方でそのまま参照として読める。
    #[test]
    fn rewritten_env_lines_parse_as_serk_references() {
        let (out, c) = run(concat!(
            "STRIPE=op://Dev/Stripe/secret key\n",
            "export DB = \"op://Dev/Db/password\"  \n",
            "SINGLE='op://Dev/Db/password'\r\n",
        ));
        assert_eq!(c.replaced, 3);
        for line in out.lines() {
            let (_, range) = crate::exec::env_line(line).unwrap().unwrap();
            line[range].parse::<SecretRef>().unwrap();
        }
    }

    #[test]
    fn leaves_partial_and_unknown_references() {
        let (out, c) = run(concat!(
            "A=op://Dev/Db/password-2\n",
            "B=op://dev/db/password\n",
            "C=prefix-op://Dev/Db/password\n",
            "# D=op://Dev/Db/password\n",
            "E=\"op://Dev/Db/password\" trailing\n",
            "G=op://Dev/Db/password # comment\n",
            "H=\"op://Dev/Db/password\" # comment\n",
            // serk run --env-file が読めない行（export のあとがタブ、変数名が数字で始まる）。
            "export\tTAB=op://Dev/Db/password\n",
            "1BAD=op://Dev/Db/password\n",
            "url: https://example.com/op://Dev/Db/password\n",
            "F=op://Dev/Db/password\n",
        ));
        assert!(out.ends_with("F=serk://dev/Db/password\n"), "{out}");
        assert_eq!(c.replaced, 1);
        assert_eq!(c.remaining, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn rewrites_templates() {
        let (out, c) = run(concat!(
            "db: {{ op://Dev/Db/password }}\n",
            "both: {{op://Dev/Db/password}}-{{  op://Dev/Stripe/secret key  }}\n",
            "nested: {{{ op://Dev/Db/password }}}\n",
            "other: {{ .Values.x }} {{ op://Dev/None/x }}\n",
            "VAR={{ op://Dev/Db/password }}\n",
        ));
        assert_eq!(
            out,
            concat!(
                "db: {{ serk://dev/Db/password }}\n",
                "both: {{serk://dev/Db/password}}-{{  serk://dev/Stripe/secret-key  }}\n",
                "nested: {{{ serk://dev/Db/password }}}\n",
                "other: {{ .Values.x }} {{ op://Dev/None/x }}\n",
                "VAR={{ serk://dev/Db/password }}\n",
            )
        );
        assert_eq!(c.replaced, 5);
        assert_eq!(c.remaining, vec![4]);
    }

    #[test]
    fn remaining_json_contains_reference_operands_but_not_other_file_text() {
        let (_, counts) = run(concat!(
            "DUMMY_KEY=private-literal\n",
            "REFERENCE=\"op://Dev/Test Item/login\"\n",
            "template-prefix {{op://Dev/One/login}} tail {{op://Dev/Two/secret?ssh-format=openssh}} template-suffix\n",
            "ENV=op://Dev/Db/password # comment-literal {{op://Private/Comment/password}}\n",
            "OTHER=\"op://Dev/Db/password\" # quoted-comment-literal\n",
            "URL=https://example.com/op://URL/literal/password\n",
            "# {{op://Private/Comment/password}}\n",
            "QUERY=op://Dev/Db/password?other=private-query\n",
            "SUFFIX=op://Dev/Db/password;trailing-literal\n",
            "PLAIN=ordinary # {{op://Private/Comment/password}}\n",
            "TEXT='opening\n",
            "INNER=op://Plaintext/Multiline/passphrase\n",
            "last'\n",
        ));
        let json = results_json(
            &[FileResult {
                path: PathBuf::from("config.tpl"),
                counts,
                written: false,
                error: None,
            }],
            true,
        );
        let details = &json["files"][0]["remaining_details"];
        assert_eq!(details[0]["line"], 2);
        assert_eq!(
            details[0]["references"],
            serde_json::json!(["op://Dev/Test Item/login"])
        );
        assert_eq!(
            details[1]["references"],
            serde_json::json!([
                "op://Dev/One/login",
                "op://Dev/Two/secret?ssh-format=openssh"
            ])
        );
        for index in 2..=3 {
            assert_eq!(details[index]["reason"], "値の後ろにコメントがある");
            assert_eq!(details[index]["references"], serde_json::json!([]));
        }
        let shown = json.to_string();
        for forbidden in [
            "DUMMY_KEY",
            "literal",
            "template-prefix",
            "template-suffix",
            "Private/Comment",
            "private-query",
            "Plaintext/Multiline",
        ] {
            assert!(!shown.contains(forbidden), "{shown}");
        }
    }

    #[test]
    fn env_diagnostics_only_report_complete_reference_values() {
        let input = b"A=ordinary # {{op://Private/Comment/password}}\nB='{{op://Private/Literal/password}}'\nC=op://My Vault/Item/field name\n";
        let (_, counts) = rewrite(input, &HashMap::new(), true);
        assert_eq!(counts.remaining, [1, 2, 3]);
        assert!(counts.details[0].references.is_empty());
        assert!(counts.details[1].references.is_empty());
        assert_eq!(
            counts.details[2].references,
            ["op://My Vault/Item/field name"]
        );
    }

    #[test]
    fn multiline_boundaries_hide_reference_shaped_values() {
        let input = b"TEXT='opening\nINNER=op://Private/Multiline/field\nclosing'\nREF=op://Dev/Item/password\n";
        for is_env_file in [true, false] {
            let (_, counts) = rewrite(input, &HashMap::new(), is_env_file);
            assert_eq!(counts.remaining, [2, 4]);
            assert!(counts.details[0].references.is_empty());
            assert_eq!(counts.details[0].reason, "値の境界を確定できない");
            assert_eq!(counts.details[1].references, ["op://Dev/Item/password"]);
        }
    }

    #[test]
    fn ambiguous_assignment_forms_do_not_resume_candidate_output() {
        for prefix in ["\u{feff}TEXT='", "export\tTEXT='", "TEXT: '"] {
            let input = format!(
                "{prefix}opening\nINNER=op://Private/Multiline/field\nclosing'\nREF=op://Dev/Item/password\n"
            );
            for is_env_file in [true, false] {
                let (_, counts) = rewrite(input.as_bytes(), &HashMap::new(), is_env_file);
                assert_eq!(counts.remaining, [2, 4]);
                assert!(
                    counts
                        .details
                        .iter()
                        .all(|detail| detail.references.is_empty())
                );
            }
        }
    }

    #[test]
    fn ambiguous_whitespace_is_not_removed_to_make_a_reference_candidate() {
        for text in [
            "REF=\u{a0}op://Dev/Item/password",
            "REF=op://Dev/Item/password\u{a0}",
        ] {
            let (_, counts) = rewrite(text.as_bytes(), &HashMap::new(), true);
            assert_eq!(counts.remaining, [1]);
            assert!(counts.details[0].references.is_empty());
            assert_eq!(counts.details[0].reason, "値の境界を確定できない");
        }
    }

    #[test]
    fn uncertain_boundaries_keep_later_candidates_hidden() {
        for prefix in [
            "\u{feff}TEXT='opening",
            "TEXT='ambiguous\\'",
            "TEXT= \t",
            "  # TEXT='unknown",
            "TEXT='closed' extra",
        ] {
            let input =
                format!("REF=op://Dev/Item/first\n{prefix}\nINNER=op://Private/Multiline/field\n");
            let (_, counts) = rewrite(input.as_bytes(), &HashMap::new(), true);
            assert_eq!(counts.remaining, [1, 3]);
            assert_eq!(counts.details[0].references, ["op://Dev/Item/first"]);
            assert!(counts.details[1].references.is_empty());
            assert_eq!(counts.details[1].reason, "値の境界を確定できない");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn explicit_replacements_follow_the_map_rules() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let file = dir.path().join(".env");
        let original = "KEY='op://Dev/Deploy/private key?ssh-format=openssh'\nALT={{op://Dev/DB/password}}\nMISS=op://Dev/db/password\n";
        std::fs::write(&file, original).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let files = [file];
        let options = [
            "op://Dev/Deploy/private key?ssh-format=openssh=serk://dev/ssh/key",
            "op://Dev/DB/password=serk://dev/db/password",
        ]
        .map(str::to_owned);
        let results = rewrite_files(&files, None, &options, true).unwrap();
        assert_eq!(results[0].counts.replaced, 2);
        assert!(!results[0].written);
        assert_eq!(dir.read(".env"), original);

        let mut conflict = options.to_vec();
        conflict.push("op://Dev/DB/password=serk://dev/db/other".to_owned());
        let Err(err) = rewrite_files(&files, None, &conflict, false) else {
            panic!("置き換え先の競合を受け付けた");
        };
        assert!(!err.to_string().contains("op://Dev/DB"));
        assert_eq!(dir.read(".env"), original);

        let results = rewrite_files(&files, None, &options, false).unwrap();
        assert!(results[0].written);
        assert_eq!(results[0].counts.remaining, [3]);
        assert_eq!(
            dir.read(".env"),
            "KEY='serk://dev/ssh/key'\nALT={{serk://dev/db/password}}\nMISS=op://Dev/db/password\n"
        );
    }

    #[test]
    fn map_errors_name_only_the_line() {
        for (text, line) in [
            ("op://a/b/c\n", 1),
            ("op://a/b/c\tserk://v/i/f\nop://a/b/c\tserk://v/i/g\n", 2),
            ("op://a/b/c\tserk://v/i\n", 1),
            ("\nnot-op\tserk://v/i/f\n", 2),
        ] {
            let err = parse_map(text.as_bytes()).unwrap_err().to_string();
            assert!(err.contains(&format!("{line} 行目")), "{err}");
            assert!(
                !err.contains("op://a") && !err.contains("serk://v"),
                "{err}"
            );
        }
        // 同じ行が 2 回あるのはよい。
        parse_map(b"op://a/b/c\tserk://v/i/f\nop://a/b/c\tserk://v/i/f\n").unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rewrites_files_keeping_mode_and_refusing_links() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let map = dir.path().join("refs.tsv");
        std::fs::write(&map, MAP).unwrap();
        let env = dir.path().join(".env");
        std::fs::write(
            &env,
            "DB=op://Dev/Db/password\nX=op://Dev/Other/x\nTOKEN=dummy-1\n",
        )
        .unwrap();
        std::fs::set_permissions(&env, std::fs::Permissions::from_mode(0o600)).unwrap();
        let tpl = dir.path().join("config.tpl");
        std::fs::write(&tpl, "db: {{ op://Dev/Db/password }}\n").unwrap();
        std::fs::set_permissions(&tpl, std::fs::Permissions::from_mode(0o400)).unwrap();
        // 所有者以外に権限があるファイルは、--dry-run でも断る。
        let open = dir.path().join("open.env");
        std::fs::write(&open, "DB=op://Dev/Db/password\n").unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o644)).unwrap();
        let link = dir.path().join("link.env");
        std::os::unix::fs::symlink(&env, &link).unwrap();
        let hard = dir.path().join("hard.env");
        let hard2 = dir.path().join("hard2.env");
        std::fs::write(&hard, "DB=op://Dev/Db/password\n").unwrap();
        std::fs::set_permissions(&hard, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::hard_link(&hard, &hard2).unwrap();
        // 前に止まった書き込みの一時ファイル。--dry-run では消さない。
        std::fs::write(dir.path().join("..env.serk-tmp-123"), "").unwrap();

        // --dry-run は書かない。
        let r = rewrite_files(
            &[
                env.clone(),
                tpl.clone(),
                open.clone(),
                link.clone(),
                hard.clone(),
            ],
            Some(&map),
            &[],
            true,
        )
        .unwrap();
        assert_eq!(r[0].counts.replaced, 1);
        assert_eq!(r[0].counts.remaining, vec![2]);
        assert!(!r[0].written && r[0].error.is_none());
        assert!(dir.read(".env").starts_with("DB=op://"));
        assert!(dir.path().join("..env.serk-tmp-123").exists());
        for (i, want) in [(2, "0644"), (3, "シンボリックリンク"), (4, "ハードリンク")]
        {
            let err = format!("{:#}", r[i].error.as_ref().unwrap());
            assert!(err.contains(want), "{err}");
        }

        let r = rewrite_files(
            &[env.clone(), tpl.clone(), open, link, hard, map.clone()],
            Some(&map),
            &[],
            false,
        )
        .unwrap();
        assert!(r[0].written && r[1].written);
        assert_eq!(
            dir.read(".env"),
            "DB=serk://dev/Db/password\nX=op://Dev/Other/x\nTOKEN=dummy-1\n"
        );
        assert_eq!(dir.read("config.tpl"), "db: {{ serk://dev/Db/password }}\n");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&env), 0o600);
        assert_eq!(mode(&tpl), 0o400);
        for (i, want) in [
            (2, "0644"),
            (3, "シンボリックリンク"),
            (4, "ハードリンク"),
            (5, "対応表"),
        ] {
            let err = format!("{:#}", r[i].error.as_ref().unwrap());
            assert!(err.contains(want), "{err}");
            assert!(!err.contains("op://") && !err.contains("dummy"), "{err}");
        }
        assert_eq!(dir.read("hard.env"), "DB=op://Dev/Db/password\n");
        assert_eq!(dir.read("open.env"), "DB=op://Dev/Db/password\n");

        let json = results_json(&r, false).to_string();
        assert!(json.contains("op://Dev/Other/x"), "{json}");
        assert!(!json.contains("serk://"), "{json}");
        assert!(!json.contains("dummy"), "{json}");
    }

    #[test]
    fn env_template_names_are_not_read_as_env_files() {
        for name in [
            ".env.tpl",
            ".env.template",
            ".env.example",
            ".env.example.tpl",
        ] {
            assert!(!is_env_file(Path::new(name)), "{name}");
        }
        for name in [".env", ".env.local", ".env.production", ".env.test.local"] {
            assert!(is_env_file(Path::new(name)), "{name}");
        }
    }

    /// `.env.tpl` のようなテンプレートの名前のファイルでも、`{{ op://… }}` を参照として出し、
    /// `--replace` で置き換える。
    #[cfg(target_os = "linux")]
    #[test]
    fn env_template_files_report_and_replace_template_references() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let options = [
            "op://Dev/Db/password=serk://dev/Db/password",
            "op://Dev/Stripe/secret key=serk://dev/Stripe/secret-key",
        ]
        .map(str::to_owned);
        for name in [".env.tpl", ".env.template", ".env.example"] {
            let file = dir.path().join(name);
            std::fs::write(
                &file,
                "A={{ op://Dev/Db/password }}\nB=\"{{ op://Dev/Stripe/secret key }}\"\nC=op://Dev/Db/password\n",
            )
            .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();

            let results = rewrite_files(std::slice::from_ref(&file), None, &[], true).unwrap();
            assert_eq!(results[0].counts.replaced, 0, "{name}");
            let references: Vec<_> = results[0]
                .counts
                .details
                .iter()
                .map(|detail| detail.references.clone())
                .collect();
            assert_eq!(
                references,
                [
                    ["op://Dev/Db/password"],
                    ["op://Dev/Stripe/secret key"],
                    ["op://Dev/Db/password"],
                ],
                "{name}"
            );
            assert!(
                results[0]
                    .counts
                    .details
                    .iter()
                    .all(|detail| detail.reason == "対応表に無い参照がある"),
                "{name}"
            );

            let results =
                rewrite_files(std::slice::from_ref(&file), None, &options, false).unwrap();
            assert!(results[0].written, "{name}");
            assert_eq!(results[0].counts.replaced, 3, "{name}");
            assert!(results[0].counts.remaining.is_empty(), "{name}");
            assert_eq!(
                dir.read(name),
                "A={{ serk://dev/Db/password }}\nB=\"{{ serk://dev/Stripe/secret-key }}\"\nC=serk://dev/Db/password\n",
                "{name}"
            );
        }
    }

    /// テンプレートの名前のファイルでも、複数行の値の途中・コメント・閉じていない引用符では
    /// 候補を出さない。
    #[cfg(target_os = "linux")]
    #[test]
    fn env_template_files_keep_ambiguous_lines_hidden() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        for name in [".env.tpl", ".env.template", ".env.example"] {
            let file = dir.path().join(name);
            std::fs::write(
                &file,
                concat!(
                    "OK={{ op://Dev/Db/password }}\n",
                    "TEXT='opening\n",
                    "{{ op://Private/Multiline/field }}\n",
                    "closing'\n",
                    "# {{ op://Private/Comment/field }}\n",
                    "UNCLOSED=\"{{ op://Private/Unclosed/field }}\n",
                    "AFTER=op://Private/After/field\n",
                ),
            )
            .unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
            let results = rewrite_files(std::slice::from_ref(&file), None, &[], true).unwrap();
            let details = &results[0].counts.details;
            assert_eq!(details[0].line, 1, "{name}");
            assert_eq!(details[0].references, ["op://Dev/Db/password"], "{name}");
            for detail in &details[1..] {
                assert!(detail.references.is_empty(), "{name}: {detail:?}");
            }
            let reason = |line: usize| {
                details
                    .iter()
                    .find(|detail| detail.line == line)
                    .map(|detail| detail.reason)
            };
            assert_eq!(reason(3), Some("値の境界を確定できない"), "{name}");
            assert_eq!(
                reason(5),
                Some("置き換え対象の位置または参照の形式に該当しない"),
                "{name}"
            );
            assert_eq!(reason(6), Some("値の境界を確定できない"), "{name}");
            assert_eq!(reason(7), Some("値の境界を確定できない"), "{name}");
        }
    }

    /// 単独の `{{ op://… }}` の行があっても、テンプレートのファイルでは次の行の候補を隠さない。
    #[cfg(target_os = "linux")]
    #[test]
    fn standalone_template_lines_do_not_hide_later_candidates() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let file = dir.path().join(".env.tpl");
        std::fs::write(
            &file,
            "{{ op://Dev/Db/password }}\nNEXT=op://Dev/Db/password\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let results = rewrite_files(std::slice::from_ref(&file), None, &[], true).unwrap();
        let details = &results[0].counts.details;
        assert_eq!(details.len(), 2, "{details:?}");
        for detail in details {
            assert_eq!(detail.references, ["op://Dev/Db/password"], "{detail:?}");
        }
    }

    /// 普通の `.env` は今までどおり厳しく読む（単独の `{{ … }}` の行のあとは候補を出さない）。
    #[cfg(target_os = "linux")]
    #[test]
    fn plain_env_files_keep_the_strict_boundary() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = crate::testing::TempDir::new();
        let file = dir.path().join(".env");
        std::fs::write(
            &file,
            "{{ op://Dev/Db/password }}\nNEXT=op://Dev/Db/password\n",
        )
        .unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let results = rewrite_files(std::slice::from_ref(&file), None, &[], true).unwrap();
        let details = &results[0].counts.details;
        assert_eq!(details.len(), 2, "{details:?}");
        assert!(
            details.iter().all(|detail| detail.references.is_empty()),
            "{details:?}"
        );
        assert_eq!(details[1].reason, "値の境界を確定できない");
    }
}
