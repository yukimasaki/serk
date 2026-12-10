//! `serk read` / `run` / `inject` / `check` / `apply`：キャッシュから値を取り出して使う。

use std::ffi::OsString;
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::ExitCode;

use anyhow::Context as _;
use zeroize::Zeroizing;

use crate::engine::{self, FileInspector};
use crate::items::open_store;
use crate::manifest::{Manifest, is_var_name};
use crate::resolver::SecretResolver as _;
use crate::session::Ctx;
use crate::uri::{SCHEME, SecretRef};

/// `serk read`：値を 1 つ標準出力に書く。
pub fn read(ctx: &Ctx, reference: &str, no_newline: bool) -> anyhow::Result<()> {
    let r: SecretRef = reference.parse()?;
    let (_, store) = open_store(ctx)?;
    let value = store
        .resolve(&r)?
        .with_context(|| format!("参照先がありません: {r}"))?;
    let mut out = std::io::stdout().lock();
    out.write_all(value.as_bytes())?;
    if !no_newline {
        out.write_all(b"\n")?;
    }
    out.flush()?;
    Ok(())
}

/// 環境変数の 1 行の値。
enum EnvValue {
    Ref(SecretRef),
    Literal(String),
}

/// `--env-file` の 1 行の誤り（値を含めないので、行の番号と合わせて出す）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EnvLineError {
    /// `KEY=VALUE` の形ではない。
    Form,
    /// 変数名が不正。
    Name,
}

/// `--env-file` の 1 行を読み、変数名と、値（両端の引用符を外したもの）の行の中での位置を返す。
/// 空行と `#` で始まる行は `None`。`serk import rewrite-refs` も、この読み方で値を探す。
pub(crate) fn env_line(line: &str) -> Result<Option<(&str, std::ops::Range<usize>)>, EnvLineError> {
    let lead = line.len() - line.trim_start().len();
    let body = line.trim();
    if body.is_empty() || body.starts_with('#') {
        return Ok(None);
    }
    let (body, offset) = match body.strip_prefix("export ") {
        Some(rest) => (rest, lead + "export ".len()),
        None => (body, lead),
    };
    let (key, raw) = body.split_once('=').ok_or(EnvLineError::Form)?;
    let key = key.trim();
    if !is_var_name(key) {
        return Err(EnvLineError::Name);
    }
    let value_lead = raw.len() - raw.trim_start().len();
    let value = raw.trim();
    let start = offset + body.len() - raw.len() + value_lead;
    let mut range = start..start + value.len();
    if ['"', '\''].iter().any(|q| {
        value
            .strip_prefix(*q)
            .and_then(|v| v.strip_suffix(*q))
            .is_some()
    }) {
        range = range.start + 1..range.end - 1;
    }
    Ok(Some((key, range)))
}

/// `--env-file` を読む（`KEY=VALUE`。`#` で始まる行と空行は飛ばす。値は引用符で囲んでもよい）。
fn parse_env_file(path: &Path) -> anyhow::Result<Vec<(String, EnvValue)>> {
    let text = std::fs::read_to_string(path)
        .with_context(|| format!("{} を読めません", path.display()))?;
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        // 値は秘密を含みうるので、エラーには行番号だけを出す。
        let (key, range) = match env_line(line) {
            Ok(Some(found)) => found,
            Ok(None) => continue,
            Err(EnvLineError::Form) => anyhow::bail!(
                "{}:{} は KEY=VALUE の形ではありません",
                path.display(),
                n + 1
            ),
            Err(EnvLineError::Name) => {
                anyhow::bail!("{}:{} の変数名が不正です", path.display(), n + 1)
            }
        };
        let value = &line[range];
        let parsed = if value.starts_with(SCHEME) {
            EnvValue::Ref(
                value
                    .parse()
                    .with_context(|| format!("{}:{} の参照が不正です", path.display(), n + 1))?,
            )
        } else {
            EnvValue::Literal(value.to_owned())
        };
        out.push((key.to_owned(), parsed));
    }
    Ok(out)
}

/// `serk run`：参照を値に置き換えた環境変数を子プロセスに渡して実行し、その終了コードを返す。
///
/// 置き換えるのは、`--env-file` の参照と、今の環境変数のうち値が `serk://` で始まるもの。
/// 値はディスクに書かない。子プロセスの環境変数にはそのまま入る（子プロセスと、それを読める
/// 同じ利用者のプロセスからは見える）。
pub fn run(ctx: &Ctx, env_file: Option<&Path>, argv: &[String]) -> anyhow::Result<ExitCode> {
    let (program, args) = argv
        .split_first()
        .context("実行するコマンドを `--` のあとに書いてください")?;
    let mut vars: Vec<(String, EnvValue)> = Vec::new();
    for (k, v) in std::env::vars_os() {
        let (Some(k), Some(v)) = (k.to_str(), v.to_str()) else {
            continue;
        };
        if v.starts_with(SCHEME) {
            let r = v
                .parse()
                .with_context(|| format!("環境変数 {k} の参照が不正です"))?;
            vars.push((k.to_owned(), EnvValue::Ref(r)));
        }
    }
    if let Some(path) = env_file {
        vars.extend(parse_env_file(path)?);
    }
    let mut resolved: Vec<(String, Zeroizing<String>)> = Vec::new();
    if vars.iter().any(|(_, v)| matches!(v, EnvValue::Ref(_))) {
        let (_, store) = open_store(ctx)?;
        for (k, v) in vars {
            let value = match v {
                EnvValue::Ref(r) => store
                    .resolve(&r)?
                    .with_context(|| format!("環境変数 {k} の参照先がありません: {r}"))?,
                EnvValue::Literal(s) => Zeroizing::new(s),
            };
            resolved.push((k, value));
        }
    } else {
        for (k, v) in vars {
            if let EnvValue::Literal(s) = v {
                resolved.push((k, Zeroizing::new(s)));
            }
        }
    }
    let mut cmd = std::process::Command::new(program);
    cmd.args(args);
    for (k, v) in &resolved {
        cmd.env(k, OsString::from(v.as_str()));
    }
    let status = cmd
        .status()
        .with_context(|| format!("{program} を実行できません"))?;
    drop(resolved);
    Ok(exit_code_of(status))
}

fn exit_code_of(status: std::process::ExitStatus) -> ExitCode {
    if let Some(code) = status.code() {
        return ExitCode::from(u8::try_from(code & 0xff).unwrap_or(1));
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(sig) = status.signal() {
            return ExitCode::from(u8::try_from(128 + sig).unwrap_or(1));
        }
    }
    ExitCode::FAILURE
}

/// `serk inject`：テンプレートの参照を展開して、標準出力か `--out-file` に書く。
pub fn inject(
    ctx: &Ctx,
    in_file: Option<&Path>,
    out_file: Option<&Path>,
    mode: u32,
) -> anyhow::Result<()> {
    let template = match in_file {
        Some(p) => {
            std::fs::read_to_string(p).with_context(|| format!("{} を読めません", p.display()))?
        }
        None => {
            let mut s = String::new();
            std::io::stdin()
                .read_to_string(&mut s)
                .context("標準入力を読めません")?;
            s
        }
    };
    let (_, store) = open_store(ctx)?;
    let content = crate::inject::inject(&template, &store)?;
    match out_file {
        Some(path) => {
            crate::output::write_secret_file(path, content.as_bytes(), mode)?;
            eprintln!("{} に書き出しました（権限 {mode:04o}）", path.display());
        }
        None => {
            let mut out = std::io::stdout().lock();
            out.write_all(content.as_bytes())?;
            out.flush()?;
        }
    }
    Ok(())
}

/// `serk check`。
pub fn check(ctx: &Ctx, args: &crate::CheckArgs) -> anyhow::Result<()> {
    Manifest::load(&args.config)?;
    let (_, store) = open_store(ctx)?;
    crate::check_command(args, &store, &mut std::io::stdout().lock())
}

/// `serk apply`：マニフェストのターゲットへ配布する（`--dry-run` なら計画だけを表示する）。
pub fn apply(
    ctx: &Ctx,
    config: &Path,
    target: &str,
    only: Option<&str>,
    dry_run: bool,
) -> anyhow::Result<()> {
    let manifest = Manifest::load(config)?;
    let only = only.map(engine::parse_only).transpose()?;
    let (_, store) = open_store(ctx)?;
    let plan = engine::plan(&manifest, target, only.as_deref(), &store, &FileInspector)?;
    print!("{plan}");
    if dry_run {
        return Ok(());
    }
    let sent = engine::execute(&plan, &store, &FileInspector)?;
    if sent.is_empty() {
        println!("送る変数がないので、何も書き出していません。");
    } else {
        println!("配布しました: {}", sent.join(", "));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_file_parses_refs_and_literals_without_echoing_values() {
        let dir = crate::testing::TempDir::new();
        let path = dir.path().join(".env.serk");
        std::fs::write(
            &path,
            "# comment\nexport A=serk://dev/api/token\nB=\"plain\"\n\nC='serk://dev/db/url'\n",
        )
        .unwrap();
        let vars = parse_env_file(&path).unwrap();
        let names: Vec<&str> = vars.iter().map(|(k, _)| k.as_str()).collect();
        assert_eq!(names, ["A", "B", "C"]);
        assert!(matches!(&vars[1].1, EnvValue::Literal(s) if s == "plain"));
        assert!(matches!(&vars[2].1, EnvValue::Ref(r) if r.item() == "db"));

        std::fs::write(&path, "SECRETVALUE\n").unwrap();
        let err = format!("{:#}", parse_env_file(&path).err().unwrap());
        assert!(!err.contains("SECRETVALUE"), "{err}");
        std::fs::write(&path, "X=serk://bad/SECRETVALUE\n").unwrap();
        let err = format!("{:#}", parse_env_file(&path).err().unwrap());
        assert!(!err.contains("SECRETVALUE"), "{err}");
    }
}
