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
    println!("cargo:rerun-if-env-changed=SERK_FILE_VERSION");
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
            write_version_rc(&out, "serk setup");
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
                .arg("--include-dir")
                .arg(&out)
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

/// Cargo が必ず渡す環境変数を読む。
fn var(name: &str) -> String {
    env::var(name).unwrap_or_else(|_| panic!("{name} が設定されていません"))
}
