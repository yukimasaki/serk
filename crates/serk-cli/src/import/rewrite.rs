//! `serk import rewrite-refs`：対応表（`serk import 1password --ref-map`）を使って、ファイルの `op://` の
//! 参照を `serk://` の参照に置き換える（#214）。
//!
//! ## 置き換える場所
//!
//! 1Password CLI が参照として読む場所と同じ 2 つだけを見る。
//!
//! - `.env` の値：`KEY=op://…`、`export KEY=op://…`、引用符で囲んだ値（`"op://…"`・`'op://…'`）。
//!   値は `serk run --env-file` と同じく行の終わりまで（行末のコメントは値に含まれるので、コメントの
//!   ある行は置き換えずに残す）
//! - テンプレートの `{{ op://… }}`（中の前後の空白は残す）
//!
//! その場所の参照が、対応表の左の列と 1 文字も違わずに同じときだけ置き換える（大文字と小文字も
//! 区別する。Unicode の正規化はしない）。ほかの場所の `op://` は置き換えない。
//!
//! ## 出すもの
//!
//! ファイルごとに、置き換えた件数と、置き換えたあとも `op://` を含む行の番号だけを出す。値・参照の
//! 文字列・行の中身は出さない。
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

/// `.env` の行の値のうち、参照として読む部分（行の中の位置）。
fn env_value(line: &[u8]) -> Vec<(usize, usize)> {
    let (s, e) = trim(line);
    let body = &line[s..e];
    if body.is_empty() || body[0] == b'#' {
        return Vec::new();
    }
    let mut key_start = 0;
    if let Some(rest) = body.strip_prefix(b"export") {
        if rest.first().is_some_and(|b| is_space(*b)) {
            key_start = 6 + rest
                .iter()
                .position(|b| !is_space(*b))
                .unwrap_or(rest.len());
        }
    }
    let Some(eq) = body[key_start..].iter().position(|b| *b == b'=') else {
        return Vec::new();
    };
    let key = &body[key_start..key_start + eq];
    let (ks, ke) = trim(key);
    let key = &key[ks..ke];
    // `serk run --env-file` が読める変数名だけ。
    if key.is_empty()
        || key[0].is_ascii_digit()
        || !key.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_')
    {
        return Vec::new();
    }
    let value_start = s + key_start + eq + 1;
    let value = &line[value_start..e];
    let lead = value
        .iter()
        .position(|b| !is_space(*b))
        .unwrap_or(value.len());
    let value = &value[lead..];
    let at = value_start + lead;
    match value.first() {
        Some(&q @ (b'"' | b'\'')) => {
            let Some(close) = value[1..].iter().position(|b| *b == q) else {
                return Vec::new();
            };
            // 閉じたあとには何も置かない（`serk run` は値の両端の引用符だけを外す）。
            if close + 2 != value.len() {
                return Vec::new();
            }
            vec![(at + 1, at + 1 + close)]
        }
        Some(_) => vec![(at, at + value.len())],
        None => Vec::new(),
    }
}

/// 1 行の中の置き換える箇所を探す。
fn find_in_line<'m>(
    line: &[u8],
    offset: usize,
    map: &HashMap<&[u8], &'m [u8]>,
    out: &mut Vec<Span<'m>>,
) {
    let first = out.len();
    for (s, e) in env_value(line) {
        let candidate = &line[s..e];
        if candidate.starts_with(OP_SCHEME) {
            if let Some(to) = map.get(candidate) {
                out.push(Span {
                    start: offset + s,
                    end: offset + e,
                    to,
                });
                break;
            }
        }
    }
    // `{{ … }}`。`{{{ op://… }}}` のような重なりを見落とさないよう、1 文字ずつ進める。
    let mut from = 0;
    while let Some(open) = find(&line[from..], b"{{") {
        let body_start = from + open + 2;
        let Some(close) = find(&line[body_start..], b"}}") else {
            break;
        };
        let body = &line[body_start..body_start + close];
        let (s, e) = trim(body);
        let candidate = &body[s..e];
        let (start, end) = (offset + body_start + s, offset + body_start + e);
        let overlaps = out[first..]
            .iter()
            .any(|sp| start < sp.end && sp.start < end);
        if !overlaps && candidate.starts_with(OP_SCHEME) {
            if let Some(to) = map.get(candidate) {
                out.push(Span { start, end, to });
                from = body_start + close + 2;
                continue;
            }
        }
        from += open + 1;
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 中身の参照を置き換える。置き換える箇所が無ければ、中身は `None`。
pub(crate) fn rewrite(
    content: &[u8],
    map: &HashMap<&[u8], &[u8]>,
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
    let remaining = after
        .split(|b| *b == b'\n')
        .enumerate()
        .filter(|(_, l)| find(l, OP_SCHEME).is_some())
        .map(|(i, _)| i + 1)
        .collect();
    (
        out,
        Counts {
            replaced,
            remaining,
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

fn rewrite_file(
    path: &Path,
    map: &HashMap<&[u8], &[u8]>,
    dry_run: bool,
) -> anyhow::Result<(Counts, bool)> {
    if dry_run {
        let existing = crate::output::read_existing_unlocked(path)
            .map_err(anyhow::Error::new)?
            .with_context(|| format!("{} がありません", path.display()))?;
        let (_, counts) = rewrite(&existing.content, map);
        return Ok((counts, false));
    }
    if let Ok(meta) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            meta.len() <= super::MAX_EXPORT,
            "{} が大きすぎます（{} MiB まで）",
            path.display(),
            super::MAX_EXPORT / 1024 / 1024
        );
    }
    let file = SecretFile::lock(path).map_err(anyhow::Error::new)?;
    let existing = file
        .read_existing()
        .map_err(anyhow::Error::new)?
        .with_context(|| format!("{} がありません", path.display()))?;
    let (out, counts) = rewrite(&existing.content, map);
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
    ref_map: &Path,
    dry_run: bool,
) -> anyhow::Result<Vec<FileResult>> {
    let text = read_map(ref_map)?;
    let map = parse_map(&text)?;
    let mut results = Vec::new();
    for path in files {
        let outcome = if same_file(path, ref_map) {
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
            "written": r.written,
            "error": r.error.as_ref().map(|e| format!("{e:#}")),
        })).collect::<Vec<_>>(),
    })
}

/// `serk import rewrite-refs <ファイル>… --ref-map <対応表> [--dry-run] [--json]`。
///
/// 書き換えられなかったファイルがあるか、`op://` が残っていれば、結果を出したあとに誤りを返す。
pub fn rewrite_refs(
    files: &[PathBuf],
    ref_map: &Path,
    dry_run: bool,
    json: bool,
) -> anyhow::Result<()> {
    let results = rewrite_files(files, ref_map, dry_run)?;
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
        let (out, counts) = rewrite(content.as_bytes(), &map);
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
        assert_eq!(
            c,
            Counts {
                replaced: 5,
                remaining: vec![]
            }
        );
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
            "url: https://example.com/op://Dev/Db/password\n",
            "F=op://Dev/Db/password\n",
        ));
        assert!(out.ends_with("F=serk://dev/Db/password\n"), "{out}");
        assert_eq!(
            c,
            Counts {
                replaced: 1,
                remaining: vec![1, 2, 3, 4, 5, 6, 7, 8]
            }
        );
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
        assert_eq!(
            c,
            Counts {
                replaced: 5,
                remaining: vec![4]
            }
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
            &map,
            true,
        )
        .unwrap();
        assert_eq!(
            r[0].counts,
            Counts {
                replaced: 1,
                remaining: vec![2]
            }
        );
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
            &map,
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
        assert!(
            !json.contains("op://") && !json.contains("serk://"),
            "{json}"
        );
        assert!(!json.contains("dummy"), "{json}");
    }
}
