//! Windows だけの層：コマンドの振り分けと、結果のファイルへの書き出し。

mod check;
mod hello;
mod state;
mod svc;
mod util;

use std::io::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;

use crate::report::{Report, Verdict};

/// 一時的に登録するサービスの名前。本番（`serk-agent`）と重ねない。
pub const SERVICE_NAME: &str = "serk-probe";
/// サービスを動かす仮想アカウント。
pub const SERVICE_ACCOUNT: &str = r"NT SERVICE\serk-probe";
/// サービスが待ち受けるパイプ。
pub const PIPE_NAME: &str = r"\\.\pipe\serk-probe";
/// 確かめのために作る Windows Hello の鍵の名前。本番（`serk-win-agent-unlock-v1`）と重ねない。
pub const KEY_NAME: &str = "serk-probe-v1";
/// `%ProgramData%` の下に作るフォルダの名前。
pub const INSTALL_DIR_NAME: &str = "serk-probe";
/// 実行ファイルの名前。
pub const EXE_NAME: &str = "serk-win-probe.exe";
/// 結果を追記するファイル（実行ファイルと同じフォルダ）。
pub const RESULTS_FILE: &str = "serk-probe-results.txt";

const USAGE: &str = "\
使い方: serk-win-probe.exe <コマンド>

  install       （管理者）サービス serk-probe を仮想アカウントで登録して起動する
  check         （利用者）項目 1〜4 と 8 を確かめる。確認の画面が 2 つ出る
  hello-admin   （管理者）項目 5・6：昇格したプロセスで Windows Hello の鍵を作る
  hello-user    （利用者）項目 5：昇格していないプロセスから、その鍵を開いて署名する
  uninstall     （管理者）サービス・フォルダ・Windows Hello の鍵を消す
  verify-clean  （利用者）消えたことを確かめる
  save-state    （利用者）#22 の前に、%LOCALAPPDATA%\\serk\\bin のブリッジの有無と中身を控える
  restore-state （利用者）#22 のあとに、ブリッジを控えた状態に戻し、試用の鍵 serk-win-agent-trial-v1 を消す

結果は、この実行ファイルと同じフォルダの serk-probe-results.txt に追記する。
手順は docs/windows-probe.md を参照。";

/// 管理者（昇格）で流すか、利用者（昇格しない）で流すか。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Need {
    Elevated,
    NotElevated,
}

pub fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let cmd = args.first().map(String::as_str).unwrap_or("");
    // サービスとして起動されたとき（SCM が ImagePath の引数で渡す）
    if cmd == "service" {
        return match svc::run_dispatcher() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(1)
            }
        };
    }
    let (need, run): (Need, fn(&mut Report)) = match cmd {
        "install" => (Need::Elevated, svc::install),
        "check" => (Need::NotElevated, check::check),
        "hello-admin" => (Need::Elevated, hello::hello_admin),
        "hello-user" => (Need::NotElevated, hello::hello_user),
        "uninstall" => (Need::Elevated, svc::uninstall),
        "verify-clean" => (Need::NotElevated, check::verify_clean),
        "save-state" => (Need::NotElevated, state::save_state),
        "restore-state" => (Need::NotElevated, state::restore_state),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };

    let mut report = Report::default();
    let elevated = util::is_elevated();
    report.note(format!(
        "===== {cmd}  {}  Windows {}  昇格: {} =====",
        util::now_text(),
        util::windows_version(),
        match &elevated {
            Ok(true) => "あり",
            Ok(false) => "なし",
            Err(_) => "不明",
        }
    ));
    match (need, elevated) {
        (Need::Elevated, Ok(false)) => report.add(
            Verdict::Error,
            "準備",
            "管理者として実行した PowerShell で流してください（昇格していません）",
        ),
        (Need::NotElevated, Ok(true)) => report.add(
            Verdict::Error,
            "準備",
            "管理者ではない、普通の PowerShell で流してください（昇格しています）",
        ),
        (_, Err(e)) => report.add(Verdict::Error, "準備", e),
        _ => run(&mut report),
    }

    for line in report.lines() {
        println!("{line}");
    }
    match append_results(&report) {
        Ok(path) => println!("\n結果を追記しました: {}", path.display()),
        Err(e) => eprintln!("\n結果のファイルに書けませんでした: {e}"),
    }
    if report.has_failure() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

/// 実行ファイルと同じフォルダ。
pub(crate) fn exe_dir() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    exe.parent()
        .map(PathBuf::from)
        .ok_or_else(|| "実行ファイルのフォルダが分かりません".to_string())
}

fn append_results(report: &Report) -> Result<PathBuf, String> {
    let path = exe_dir()?.join(RESULTS_FILE);
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|e| format!("{RESULTS_FILE}: {e}"))?;
    let mut text = report.lines().join("\r\n");
    text.push_str("\r\n\r\n");
    f.write_all(text.as_bytes())
        .map_err(|e| format!("{RESULTS_FILE}: {e}"))?;
    Ok(path)
}
