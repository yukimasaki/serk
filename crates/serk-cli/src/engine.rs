//! テンプレートの配布エンジン（ADR 0005 / 0010）：計画の生成、`check`、実行。
//!
//! 計画（[`Plan`]）と報告（[`CheckReport`]）は秘密の値を持たない。値を取得するのは [`execute`] だけ。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::dotenv::{self, MergeError, Rejected};
use crate::json;
use crate::manifest::{Destination, Format, Manifest, Target};
use crate::output::{self, Expect, OutputError, SecretFile};
use crate::resolver::{ResolveError, SecretResolver};
use crate::uri::SecretRef;

#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("ターゲット `{0}` はマニフェストにありません")]
    UnknownTarget(String),
    #[error("`--only` に空の名前があります")]
    EmptyOnly,
    #[error("`--only` で指定した変数はターゲットにありません: {}", .0.join(", "))]
    UnknownVars(Vec<String>),
    #[error("必須の参照が見つかりません: {}", .0.join(", "))]
    MissingRequired(Vec<String>),
    #[error("計画のあとで参照先が無くなりました: {0}")]
    Vanished(String),
    #[error(
        "計画のあとで、上書き禁止の変数が配布先に現れたか確かめられなくなりました。計画からやり直してください: {}",
        .0.join(", ")
    )]
    ProtectedChanged(Vec<String>),
    #[error("`.env` に安全に書き出せない値があります: {}", describe(.0))]
    UnsafeDotenv(Rejected),
    #[error("既存の {0} を解釈できないため、一部だけを書き換えられません")]
    Unparseable(PathBuf),
    #[error("既存の {path} を読めません")]
    ReadExisting {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("JSON を組み立てられません")]
    Json,
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    #[error(transparent)]
    Output(#[from] OutputError),
}

fn describe(rejected: &Rejected) -> String {
    rejected
        .iter()
        .map(|(name, why)| format!("{name}（{why}）"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// 計画上の変数の状態。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VarStatus {
    /// 配布する。
    Send,
    /// 任意の変数で参照先が無いので飛ばす。
    SkipOptional,
    /// 必須の参照先が無い。1 つでもあれば実行しない。
    MissingRequired,
    /// 上書き禁止で、配布先にすでにある（または有無を確かめられない）ので送らない。
    ProtectedExisting,
}

impl fmt::Display for VarStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(match self {
            Self::Send => "send",
            Self::SkipOptional => "skip-optional",
            Self::MissingRequired => "missing-required",
            Self::ProtectedExisting => "protected-existing",
        })
    }
}

/// 配布先に変数があるかどうか。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Presence {
    Present,
    Absent,
    /// 確かめられない。上書き禁止の変数は送らない。
    Unknown,
}

/// `protect_overwrite` の配布先検証フック。
pub trait DestinationInspector {
    fn presence(&self, destination: &Destination, format: Format, var: &str) -> Presence;
}

/// ファイルの配布先は中身を読んで判定する。外部コマンドの配布先は [`Presence::Unknown`]。
#[derive(Debug, Default, Clone, Copy)]
pub struct FileInspector;

impl DestinationInspector for FileInspector {
    fn presence(&self, destination: &Destination, format: Format, var: &str) -> Presence {
        let Destination::File { path, .. } = destination else {
            return Presence::Unknown;
        };
        match output::read_secret_file(path) {
            Ok(content) => presence_in(content.as_deref().map(Vec::as_slice), format, var),
            Err(_) => Presence::Unknown,
        }
    }
}

/// ファイルの内容（無ければ `None`）に変数があるかを返す。
fn presence_in(content: Option<&[u8]>, format: Format, var: &str) -> Presence {
    let Some(content) = content else {
        return Presence::Absent;
    };
    let found = std::str::from_utf8(content)
        .ok()
        .and_then(|text| match format {
            Format::Dotenv => dotenv::contains_key(text, var).ok(),
            Format::Json => json::parse_string_object(text).map(|map| map.contains_key(var)),
        });
    match found {
        Some(true) => Presence::Present,
        Some(false) => Presence::Absent,
        None => Presence::Unknown,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanEntry {
    pub name: String,
    pub reference: SecretRef,
    pub status: VarStatus,
    pub protect_overwrite: bool,
}

/// 1 つのターゲットの配布計画。
#[derive(Debug, Clone)]
pub struct Plan {
    target: String,
    format: Format,
    destination: Destination,
    entries: Vec<PlanEntry>,
    partial: bool,
}

impl Plan {
    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn entries(&self) -> &[PlanEntry] {
        &self.entries
    }

    pub fn has_missing_required(&self) -> bool {
        self.entries
            .iter()
            .any(|e| e.status == VarStatus::MissingRequired)
    }

    fn names_with(&self, status: VarStatus) -> impl Iterator<Item = &PlanEntry> {
        self.entries.iter().filter(move |e| e.status == status)
    }
}

/// `--dry-run` の表示。
impl fmt::Display for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "target {} ({}) -> ", self.target, self.format)?;
        match &self.destination {
            Destination::File { path, mode } => {
                writeln!(f, "file {} (mode {mode:04o})", path.display())?;
            }
            Destination::Command { argv, .. } => writeln!(f, "command {argv:?}")?,
        }
        for entry in &self.entries {
            writeln!(
                f,
                "  {:<18} {}  {}",
                entry.status, entry.name, entry.reference
            )?;
        }
        Ok(())
    }
}

/// `--only A,B` の値を分ける。
pub fn parse_only(value: &str) -> Result<Vec<String>, EngineError> {
    value
        .split(',')
        .map(|name| {
            let name = name.trim();
            if name.is_empty() {
                Err(EngineError::EmptyOnly)
            } else {
                Ok(name.to_owned())
            }
        })
        .collect()
}

fn find_target<'a>(manifest: &'a Manifest, name: &str) -> Result<&'a Target, EngineError> {
    manifest
        .targets
        .get(name)
        .ok_or_else(|| EngineError::UnknownTarget(name.to_owned()))
}

/// 配布計画を作る。値は取得しない。
pub fn plan(
    manifest: &Manifest,
    target_name: &str,
    only: Option<&[String]>,
    resolver: &dyn SecretResolver,
    inspector: &dyn DestinationInspector,
) -> Result<Plan, EngineError> {
    let target = find_target(manifest, target_name)?;
    let only: Option<BTreeSet<&str>> = only.map(|names| names.iter().map(String::as_str).collect());
    if let Some(only) = &only {
        if only.is_empty() {
            return Err(EngineError::EmptyOnly);
        }
        let unknown: Vec<String> = only
            .iter()
            .filter(|name| !target.vars.contains_key(**name))
            .map(|name| (*name).to_owned())
            .collect();
        if !unknown.is_empty() {
            return Err(EngineError::UnknownVars(unknown));
        }
    }

    let mut entries = Vec::new();
    for (name, spec) in &target.vars {
        if only.as_ref().is_some_and(|o| !o.contains(name.as_str())) {
            continue;
        }
        let protected = spec.protect_overwrite
            && inspector.presence(&target.destination, target.format, name) != Presence::Absent;
        let status = if protected {
            VarStatus::ProtectedExisting
        } else if resolver.exists(&spec.reference)? {
            VarStatus::Send
        } else if spec.required {
            VarStatus::MissingRequired
        } else {
            VarStatus::SkipOptional
        };
        entries.push(PlanEntry {
            name: name.clone(),
            reference: spec.reference.clone(),
            status,
            protect_overwrite: spec.protect_overwrite,
        });
    }
    Ok(Plan {
        target: target_name.to_owned(),
        format: target.format,
        destination: target.destination.clone(),
        entries,
        partial: only.is_some(),
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CheckStatus {
    Ok,
    MissingOptional,
    MissingRequired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckEntry {
    pub target: String,
    pub name: String,
    pub reference: SecretRef,
    pub status: CheckStatus,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub entries: Vec<CheckEntry>,
}

impl CheckReport {
    /// 必須の参照がすべてそろっているか。
    pub fn is_ok(&self) -> bool {
        self.entries
            .iter()
            .all(|e| e.status != CheckStatus::MissingRequired)
    }
}

impl fmt::Display for CheckReport {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for e in &self.entries {
            let status = match e.status {
                CheckStatus::Ok => "ok",
                CheckStatus::MissingOptional => "missing-optional",
                CheckStatus::MissingRequired => "missing-required",
            };
            writeln!(f, "{status:<17} {}.{}  {}", e.target, e.name, e.reference)?;
        }
        Ok(())
    }
}

/// 指定したターゲット（省略時は全部）の参照先がそろっているかを調べる。
pub fn check(
    manifest: &Manifest,
    target: Option<&str>,
    resolver: &dyn SecretResolver,
) -> Result<CheckReport, EngineError> {
    if let Some(name) = target {
        find_target(manifest, name)?;
    }
    let mut entries = Vec::new();
    for (target_name, spec) in &manifest.targets {
        if target.is_some_and(|name| name != target_name) {
            continue;
        }
        for (name, var) in &spec.vars {
            let status = if resolver.exists(&var.reference)? {
                CheckStatus::Ok
            } else if var.required {
                CheckStatus::MissingRequired
            } else {
                CheckStatus::MissingOptional
            };
            entries.push(CheckEntry {
                target: target_name.clone(),
                name: name.clone(),
                reference: var.reference.clone(),
                status,
            });
        }
    }
    Ok(CheckReport { entries })
}

/// 計画を実行し、配布した変数名を返す。
///
/// - 必須の欠けや `.env` に書けない値があれば、何も出力せずに失敗する。
/// - 送る変数が 1 つも無ければ、ファイルもコマンドも触らない。
/// - ファイルは原則として全体を作り直す。`--only` を使った場合と、上書き禁止で送らない変数が
///   ある場合は、送る変数の行だけを差し替えて、ほかは残す。
/// - 上書き禁止の変数は、書き込む直前にもう一度確かめる。ファイルは、確かめた内容のまま
///   変わっていない場合にだけ置き換える。
pub fn execute(
    plan: &Plan,
    resolver: &dyn SecretResolver,
    inspector: &dyn DestinationInspector,
) -> Result<Vec<String>, EngineError> {
    let missing: Vec<String> = plan
        .names_with(VarStatus::MissingRequired)
        .map(|e| e.name.clone())
        .collect();
    if !missing.is_empty() {
        return Err(EngineError::MissingRequired(missing));
    }

    let mut values: Vec<(&str, Zeroizing<String>)> = Vec::new();
    for entry in plan.names_with(VarStatus::Send) {
        let value = resolver
            .resolve(&entry.reference)?
            .ok_or_else(|| EngineError::Vanished(entry.name.clone()))?;
        values.push((&entry.name, value));
    }
    if values.is_empty() {
        return Ok(Vec::new());
    }
    let vars: Vec<(&str, &str)> = values.iter().map(|(n, v)| (*n, v.as_str())).collect();

    // 計画で「送らない」と決めたもの以外の上書き禁止の変数は、配布先に無いはずのもの。
    let unprotected = |presence: &dyn Fn(&str) -> Presence| {
        let changed: Vec<String> = plan
            .entries
            .iter()
            .filter(|e| e.protect_overwrite && e.status != VarStatus::ProtectedExisting)
            .filter(|e| presence(&e.name) != Presence::Absent)
            .map(|e| e.name.clone())
            .collect();
        if changed.is_empty() {
            Ok(())
        } else {
            Err(EngineError::ProtectedChanged(changed))
        }
    };

    match &plan.destination {
        Destination::Command { argv, cwd } => {
            let content = render(plan.format, &vars)?;
            unprotected(&|var| inspector.presence(&plan.destination, plan.format, var))?;
            output::pipe_to_command(argv, cwd, &content)?;
        }
        Destination::File { path, mode } => {
            let file = SecretFile::lock(path)?;
            // 判定、マージ、置き換え前の照合に、同じ内容を使う。
            let snapshot =
                output::read_secret_file(path).map_err(|source| EngineError::ReadExisting {
                    path: path.clone(),
                    source,
                })?;
            let current = snapshot.as_deref().map(Vec::as_slice);
            unprotected(&|var| presence_in(current, plan.format, var))?;
            let keep_others =
                plan.partial || plan.names_with(VarStatus::ProtectedExisting).count() > 0;
            let content = match current.filter(|_| keep_others) {
                Some(existing) => merge(plan.format, path, existing, &vars)?,
                None => render(plan.format, &vars)?,
            };
            file.replace(
                &content,
                *mode,
                current.map_or(Expect::Absent, Expect::Content),
            )?;
        }
    }
    Ok(values.iter().map(|(n, _)| (*n).to_owned()).collect())
}

fn render(format: Format, vars: &[(&str, &str)]) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    match format {
        Format::Dotenv => {
            let text = dotenv::render(vars).map_err(EngineError::UnsafeDotenv)?;
            Ok(Zeroizing::new(text.as_bytes().to_vec()))
        }
        Format::Json => to_json(&vars.iter().copied().collect()),
    }
}

fn merge(
    format: Format,
    path: &Path,
    existing: &[u8],
    vars: &[(&str, &str)],
) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    let unparseable = || EngineError::Unparseable(path.to_owned());
    let existing = std::str::from_utf8(existing).map_err(|_| unparseable())?;
    match format {
        Format::Dotenv => {
            let text = dotenv::merge(existing, vars).map_err(|err| match err {
                MergeError::Unparseable => unparseable(),
                MergeError::Rejected(rejected) => EngineError::UnsafeDotenv(rejected),
            })?;
            Ok(Zeroizing::new(text.as_bytes().to_vec()))
        }
        Format::Json => {
            let old = json::parse_string_object(existing).ok_or_else(unparseable)?;
            let mut map: BTreeMap<&str, &str> =
                old.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            map.extend(vars.iter().copied());
            to_json(&map)
        }
    }
}

fn to_json(map: &BTreeMap<&str, &str>) -> Result<Zeroizing<Vec<u8>>, EngineError> {
    // エスケープは 1 バイトが最大 6 バイトになる。再確保を避けるために先に取る。
    let capacity = 4 + map
        .iter()
        .map(|(k, v)| (k.len() + v.len()) * 6 + 8)
        .sum::<usize>();
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    serde_json::to_writer_pretty(&mut *out, map).map_err(|_| EngineError::Json)?;
    out.push(b'\n');
    Ok(out)
}

#[cfg(test)]
mod tests;
