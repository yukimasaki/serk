//! Windows 向けのビルドで、実行ファイルにアプリケーション マニフェスト（comctl32 v6 など）を埋め込む。
//!
//! 確認のウィンドウ（`TaskDialogIndirect`）は comctl32 v6 にしか無いので、マニフェストが無いと
//! 実行ファイルが起動できない。依存のクレートを足さずに済むよう、MSVC はリンカーの
//! `/MANIFESTINPUT` で、GNU（MinGW-w64）は `windres` で作ったリソースのオブジェクトで埋め込む。
//! `windres` は環境変数 `WINDRES` で変えられる（既定は、クロスビルドなら
//! `x86_64-w64-mingw32-windres`、Windows の上なら `windres`）。

use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=res/serk-win-agent.manifest");
    println!("cargo:rerun-if-changed=res/serk-win-agent.rc");
    println!("cargo:rerun-if-env-changed=WINDRES");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("res");
    let manifest = dir.join("serk-win-agent.manifest");
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => {
            println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
            println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        }
        _ => {
            let out = PathBuf::from(var("OUT_DIR")).join("serk-win-agent-res.o");
            let windres = env::var("WINDRES").unwrap_or_else(|_| {
                let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
                if cfg!(windows) {
                    "windres".to_string()
                } else {
                    format!("{arch}-w64-mingw32-windres")
                }
            });
            let status = Command::new(&windres)
                .arg("--input")
                .arg(dir.join("serk-win-agent.rc"))
                .arg("--output-format=coff")
                .arg("--output")
                .arg(&out)
                .arg("--include-dir")
                .arg(&dir)
                .status()
                .unwrap_or_else(|e| {
                    panic!("{windres} を起動できません（MinGW-w64 が要ります）: {e}")
                });
            assert!(status.success(), "{windres} が失敗しました: {status}");
            println!("cargo:rustc-link-arg={}", out.display());
        }
    }
}

/// Cargo が必ず渡す環境変数を読む。
fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} が設定されていません"))
}
