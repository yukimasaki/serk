//! `serk-setup.exe` のビルド。
//!
//! - アプリケーション マニフェスト（`requireAdministrator`）を埋め込む。GNU（MinGW-w64）は `windres`
//!   （環境変数 `WINDRES` で変えられる）、MSVC はリンカーの `/MANIFESTINPUT`
//! - 環境変数 `SERK_SETUP_MSI`（MSI のパス）と `SERK_SETUP_VERSION`（MSI の版）があれば、MSI を埋め込み、
//!   その SHA-256 を控える（`OUT_DIR/embedded.rs`）。無ければ埋め込まない（`cargo test` や clippy のため。
//!   そのときの `serk-setup.exe` は、MSI が無いと言って止まる）。配る `serk-setup.exe` は、リリースの
//!   ジョブが MSI を作ったあとでビルドする

use std::env;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use sha2::{Digest, Sha256};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=res/serk-setup.manifest");
    println!("cargo:rerun-if-changed=res/serk-setup.rc");
    println!("cargo:rerun-if-env-changed=WINDRES");
    println!("cargo:rerun-if-env-changed=SERK_SETUP_MSI");
    println!("cargo:rerun-if-env-changed=SERK_SETUP_VERSION");
    let out = PathBuf::from(var("OUT_DIR"));
    embed_msi(&out);
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let res = PathBuf::from(var("CARGO_MANIFEST_DIR")).join("res");
    match env::var("CARGO_CFG_TARGET_ENV").as_deref() {
        Ok("msvc") => {
            println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
                res.join("serk-setup.manifest").display()
            );
            println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:level='requireAdministrator'");
        }
        _ => {
            let obj = out.join("serk-setup-res.o");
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
                .arg(res.join("serk-setup.rc"))
                .arg("--output-format=coff")
                .arg("--output")
                .arg(&obj)
                .arg("--include-dir")
                .arg(&res)
                .status()
                .unwrap_or_else(|e| {
                    panic!("{windres} を起動できません（MinGW-w64 が要ります）: {e}")
                });
            assert!(status.success(), "{windres} が失敗しました: {status}");
            println!("cargo:rustc-link-arg-bins={}", obj.display());
        }
    }
}

/// `OUT_DIR/embedded.rs` に、埋め込む MSI（無ければ `None`）を書く。
fn embed_msi(out: &std::path::Path) {
    let code = match (env::var("SERK_SETUP_MSI"), env::var("SERK_SETUP_VERSION")) {
        (Ok(path), Ok(version)) if !path.is_empty() && !version.is_empty() => {
            println!("cargo:rerun-if-changed={path}");
            let bytes = std::fs::read(&path)
                .unwrap_or_else(|e| panic!("SERK_SETUP_MSI（{path}）を読めません: {e}"));
            let mut hex = String::new();
            for b in Sha256::digest(&bytes) {
                let _ = write!(hex, "{b:02x}");
            }
            format!(
                "pub const EMBEDDED: Option<Embedded> = Some(Embedded {{ msi: include_bytes!({path:?}), version: {version:?}, sha256: {hex:?} }});\n"
            )
        }
        (Ok(p), _) if !p.is_empty() => {
            panic!("SERK_SETUP_MSI を渡すときは SERK_SETUP_VERSION も渡してください")
        }
        _ => "pub const EMBEDDED: Option<Embedded> = None;\n".to_string(),
    };
    let file = out.join("embedded.rs");
    std::fs::write(&file, code).unwrap_or_else(|e| panic!("{} を書けません: {e}", file.display()));
}

/// Cargo が必ず渡す環境変数を読む。
fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} が設定されていません"))
}
