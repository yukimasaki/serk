//! `serk` CLI のコマンド定義（ADR 0005 / 0009 / 0010）。
//!
//! テンプレート配布エンジン（[`manifest`] / [`engine`] / [`inject`]）は実装済み。
//! シークレットストア（[`resolver::SecretResolver`] の実装）と、各コマンドの接続は後続の Issue で実装する。
//! 秘密の値をコマンドライン引数で受け取らない（値は標準入力・生成・Vault から得る）。

pub mod dotenv;
pub mod engine;
pub mod inject;
pub mod json;
pub mod manifest;
pub mod output;
pub mod resolver;
pub mod uri;

#[cfg(test)]
mod testing;

use std::io::Write;
use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

use crate::manifest::Manifest;
use crate::resolver::SecretResolver;

/// 開発者向けのゼロ知識シークレットマネージャー。
#[derive(Debug, Parser)]
#[command(name = "serk", version, about, long_about = None)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// アイテムを取得・一覧・作成・編集・削除する。
    #[command(subcommand)]
    Item(ItemCommand),
    /// `serk://<vault>/<item>/<field>` の値を 1 つ取り出す。
    Read(ReadArgs),
    /// 秘密の値を子プロセスの環境変数に渡してコマンドを実行する（ディスクに書かない）。
    Run(RunArgs),
    /// テンプレート中の参照を展開して出力する。
    Inject(InjectArgs),
    /// マニフェスト（`serk.toml`）の必須キーがそろっているかを、値を出さずに確かめる。
    Check(CheckArgs),
    /// サーバとローカルの暗号化キャッシュを同期する。
    Sync,
    /// この端末のローカルキャッシュ・設定・セッションを消去する。
    Purge(PurgeArgs),
}

#[derive(Debug, Subcommand)]
pub enum ItemCommand {
    /// アイテムを 1 件取得する。
    Get(ItemRef),
    /// アイテムを一覧する。
    List {
        /// 対象の Vault。
        #[arg(long)]
        vault: Option<String>,
    },
    /// アイテムを作成する。
    Create(ItemRef),
    /// アイテムを編集する。
    Edit(ItemRef),
    /// アイテムをゴミ箱へ移す。
    Delete(ItemRef),
}

#[derive(Debug, Args)]
pub struct ItemRef {
    /// アイテムの名前または ID。
    pub item: String,
    /// 対象の Vault。
    #[arg(long)]
    pub vault: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReadArgs {
    /// 参照（例：`serk://dev/api/token`）。
    pub reference: String,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    /// 環境変数の参照を書いたファイル。
    #[arg(long)]
    pub env_file: Option<PathBuf>,
    /// 実行するコマンド（`--` のあとに書く）。
    #[arg(last = true, required = true)]
    pub command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct InjectArgs {
    /// 入力のテンプレート（省略時は標準入力）。
    #[arg(long = "in-file", short = 'i')]
    pub in_file: Option<PathBuf>,
    /// 出力先（省略時は標準出力）。
    #[arg(long = "out-file", short = 'o')]
    pub out_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// マニフェストのパス。
    #[arg(long, default_value = "serk.toml")]
    pub config: PathBuf,
    /// 確かめるターゲット。
    #[arg(long)]
    pub target: Option<String>,
}

#[derive(Debug, Args)]
pub struct PurgeArgs {
    /// 確認を省略する。
    #[arg(long)]
    pub yes: bool,
}

/// `serk check` の本体。必須の参照が欠けていればエラー（終了コード 1）を返す。
pub fn check_command(
    args: &CheckArgs,
    resolver: &dyn SecretResolver,
    out: &mut dyn Write,
) -> anyhow::Result<()> {
    let manifest = Manifest::load(&args.config)?;
    let report = engine::check(&manifest, args.target.as_deref(), resolver)?;
    write!(out, "{report}")?;
    anyhow::ensure!(report.is_ok(), "必須の参照が不足しています");
    Ok(())
}

/// コマンドを実行する。
pub fn run(cli: Cli) -> anyhow::Result<()> {
    let name = match cli.command {
        Command::Item(_) => "item",
        Command::Read(_) => "read",
        Command::Run(_) => "run",
        Command::Inject(_) => "inject",
        Command::Check(args) => {
            // ストアが無くても、マニフェストの誤りは先に知らせる。
            Manifest::load(&args.config)?;
            "check"
        }
        Command::Sync => "sync",
        Command::Purge(_) => "purge",
    };
    anyhow::bail!("`serk {name}` はまだ実装されていません")
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory as _;

    #[test]
    fn command_definition_is_valid() {
        Cli::command().debug_assert();
    }

    #[test]
    fn help_lists_all_subcommands() {
        let help = Cli::command().render_help().to_string();
        assert!(help.contains("Usage: serk"));
        for sub in ["item", "read", "run", "inject", "check", "sync", "purge"] {
            assert!(help.contains(sub), "--help に {sub} がありません:\n{help}");
        }
    }

    #[test]
    fn help_flag_and_version_flag_are_handled_by_clap() {
        let err = Cli::try_parse_from(["serk", "--help"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayHelp);

        let err = Cli::try_parse_from(["serk", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert!(err.to_string().contains(env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn item_help_lists_operations() {
        let mut cmd = Cli::command();
        let help = cmd
            .find_subcommand_mut("item")
            .unwrap()
            .render_help()
            .to_string();
        for op in ["get", "list", "create", "edit", "delete"] {
            assert!(help.contains(op), "{op}");
        }
    }

    #[test]
    fn run_takes_command_after_double_dash() {
        let cli = Cli::try_parse_from(["serk", "run", "--", "env", "-0"]).unwrap();
        let Command::Run(args) = cli.command else {
            panic!("run として解釈されていません");
        };
        assert_eq!(args.command, ["env", "-0"]);
    }

    #[test]
    fn unimplemented_commands_return_error() {
        let cli = Cli::try_parse_from(["serk", "sync"]).unwrap();
        assert!(run(cli).is_err());
    }

    #[test]
    fn check_command_fails_when_required_reference_is_missing() {
        let dir = testing::TempDir::new();
        let config = dir.path().join("serk.toml");
        std::fs::write(
            &config,
            "schema = 1\n[targets.t]\nformat = \"dotenv\"\noutput = \".env\"\n\
             [targets.t.vars]\nA = { ref = \"serk://v/i/a\" }\n",
        )
        .unwrap();
        let config = config.to_str().unwrap();
        let cli = Cli::try_parse_from(["serk", "check", "--config", config]).unwrap();
        let Command::Check(args) = cli.command else {
            panic!("check として解釈されていません");
        };

        let mut out = Vec::new();
        let empty = testing::MockResolver::default();
        assert!(check_command(&args, &empty, &mut out).is_err());
        assert!(String::from_utf8(out).unwrap().contains("missing-required"));

        let full = testing::MockResolver::new(&[("serk://v/i/a", "SECRETVALUE")]);
        let mut out = Vec::new();
        check_command(&args, &full, &mut out).unwrap();
        assert!(!String::from_utf8(out).unwrap().contains("SECRETVALUE"));
    }
}
