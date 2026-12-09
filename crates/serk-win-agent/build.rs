//! Windows 向けのビルドで、実行ファイルにリソースを埋め込む。
//!
//! - アプリケーション マニフェスト（comctl32 v6 など）：3 つの実行ファイルすべて。確認のウィンドウ
//!   （`TaskDialogIndirect`）は comctl32 v6 にしか無いので、マニフェストが無いと実行ファイルが起動できない
//! - 版（VERSIONINFO）：3 つの実行ファイルすべて（[`write_version_rc`]）
//! - message table（`res/serk-agent-messages.mc`。ID 1 の本文は `%1`）：`serk-win-agent.exe` だけ。
//!   イベントログのソース `serk-agent` の `EventMessageFile` にこの exe を登録する（#44）。無いと、
//!   イベント ビューアーと `Get-WinEvent` の `Message` が空になる
//!
//! 依存のクレートを足さずに済むよう、GNU（MinGW-w64）は `windmc` と `windres` で作ったリソースの
//! オブジェクトを、実行ファイルごとにリンクする。`windmc`・`windres` は環境変数 `WINDMC`・`WINDRES` で
//! 変えられる（既定は、クロスビルドなら `x86_64-w64-mingw32-windmc` など、Windows の上なら `windmc`）。
//! MSVC はリンカーの `/MANIFESTINPUT` でマニフェストだけを埋め込む（配布物は GNU でビルドするので、
//! message table は入れない）。

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

/// message table を埋め込む実行ファイル。
const AGENT_BIN: &str = "serk-win-agent";
/// マニフェストだけを埋め込む実行ファイル。
const OTHER_BINS: &[&str] = &["serk-wsl-bridge", "serk-approver"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=res/serk-win-agent.manifest");
    println!("cargo:rerun-if-changed=res/serk-win-agent.rc");
    println!("cargo:rerun-if-changed=res/serk-agent-messages.mc");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=WINDMC");
    println!("cargo:rerun-if-env-changed=SERK_FILE_VERSION");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let res = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("res");
    let manifest = res.join("serk-win-agent.manifest");
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => {
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        }
        _ => {
            let out = PathBuf::from(var("OUT_DIR"));
            // マニフェストだけ（ブリッジ・承認ヘルパー）
            write_version_rc(&out, "serk Windows agent");
            let base = out.join("serk-win-agent-res.o");
            windres(&res.join("serk-win-agent.rc"), &base, &[&res, &out]);
            for bin in OTHER_BINS {
                println!("cargo:rustc-link-arg-bin={bin}={}", base.display());
            }

            // マニフェストと message table（サービスの exe）
            let mc_dir = out.join("mc");
            std::fs::create_dir_all(&mc_dir)
                .unwrap_or_else(|e| panic!("{} を作れません: {e}", mc_dir.display()));
            let windmc = tool("WINDMC", "windmc");
            let status = Command::new(&windmc)
                .arg("-h")
                .arg(&mc_dir)
                .arg("-r")
                .arg(&mc_dir)
                .arg(res.join("serk-agent-messages.mc"))
                .status()
                .unwrap_or_else(|e| {
                    panic!("{windmc} を起動できません（MinGW-w64 の binutils が要ります）: {e}")
                });
            assert!(status.success(), "{windmc} が失敗しました: {status}");
            // windmc は言語を解決できないと、終了コード 0 のまま空の .rc を書くことがあるので、中身を確かめる
            let mc_rc = mc_dir.join("serk-agent-messages.rc");
            let generated = std::fs::read_to_string(&mc_rc)
                .unwrap_or_else(|e| panic!("{} を読めません: {e}", mc_rc.display()));
            assert!(
                generated.contains("MESSAGETABLE"),
                "{windmc} が message table を作りませんでした（{}）",
                mc_rc.display()
            );
            let agent_rc = out.join("serk-win-agent-full.rc");
            std::fs::write(
                &agent_rc,
                "1 24 \"serk-win-agent.manifest\"\n#include \"serk-agent-messages.rc\"\n#include \"serk-version.rc\"\n",
            )
            .unwrap_or_else(|e| panic!("{} を書けません: {e}", agent_rc.display()));
            let agent = out.join("serk-win-agent-full-res.o");
            windres(&agent_rc, &agent, &[&res, &mc_dir, &out]);
            println!("cargo:rustc-link-arg-bin={AGENT_BIN}={}", agent.display());
        }
    }
}

/// 実行ファイルの版（VERSIONINFO）を書いた `serk-version.rc` を `dir` に作る。版は環境変数
/// `SERK_FILE_VERSION`（リリースのジョブが MSI の版を渡す）か、無ければ crate の版。MSI は、版の無い
/// ファイルを更新日時しだいで上書きしないことがあるので、版を入れて置き換えを確かにする（#44）。
fn write_version_rc(dir: &std::path::Path, description: &str) {
    let version = env::var("SERK_FILE_VERSION")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| var("CARGO_PKG_VERSION"));
    let parts: Vec<u16> = version
        .split('.')
        .map(|p| {
            p.parse()
                .unwrap_or_else(|_| panic!("版（{version}）は X.Y.Z の数で書いてください"))
        })
        .collect();
    assert!(
        parts.len() == 3,
        "版（{version}）は X.Y.Z の形で書いてください"
    );
    let (a, b, c) = (parts[0], parts[1], parts[2]);
    let rc = format!(
        "1 VERSIONINFO\nFILEVERSION {a},{b},{c},0\nPRODUCTVERSION {a},{b},{c},0\nFILEOS 0x40004\nFILETYPE 0x1\n\
         BEGIN\n  BLOCK \"StringFileInfo\"\n  BEGIN\n    BLOCK \"040904b0\"\n    BEGIN\n\
         \x20     VALUE \"FileDescription\", \"{description}\"\n\
         \x20     VALUE \"FileVersion\", \"{a}.{b}.{c}\"\n\
         \x20     VALUE \"ProductName\", \"serk\"\n\
         \x20     VALUE \"ProductVersion\", \"{a}.{b}.{c}\"\n\
         \x20   END\n  END\n  BLOCK \"VarFileInfo\"\n  BEGIN\n    VALUE \"Translation\", 0x409, 1200\n  END\nEND\n"
    );
    let file = dir.join("serk-version.rc");
    std::fs::write(&file, rc).unwrap_or_else(|e| panic!("{} を書けません: {e}", file.display()));
}

/// `rc` をリソースのオブジェクト（COFF）にする。
fn windres(rc: &Path, out: &Path, include_dirs: &[&Path]) {
    let windres = tool("WINDRES", "windres");
    let mut cmd = Command::new(&windres);
    cmd.arg("--input")
        .arg(rc)
        .arg("--output-format=coff")
        .arg("--output")
        .arg(out);
    for d in include_dirs {
        cmd.arg("--include-dir").arg(d);
    }
    let status = cmd
        .status()
        .unwrap_or_else(|e| panic!("{windres} を起動できません（MinGW-w64 が要ります）: {e}"));
    assert!(status.success(), "{windres} が失敗しました: {status}");
}

/// 道具の名前。環境変数 `env_name` があればそれ、無ければクロスビルドなら `<arch>-w64-mingw32-<name>`。
fn tool(env_name: &str, name: &str) -> String {
    env::var(env_name).unwrap_or_else(|_| {
        let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
        if cfg!(windows) {
            name.to_string()
        } else {
            format!("{arch}-w64-mingw32-{name}")
        }
    })
}

/// Cargo が必ず渡す環境変数を読む。
fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} が設定されていません"))
}
