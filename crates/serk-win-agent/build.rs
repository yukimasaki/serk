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
//!
//! cargo の feature `webview-ui` のときは、承認と解錠の画面（`web/` の `bun run build:approval` の出力、
//! `web/dist-approval/`）を埋め込む表を `OUT_DIR/approval_assets.rs` に書く（#67。[`embed_approval_ui`]）。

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
    // 承認の画面（#67）は OS に依らずに埋め込む（feature webview-ui のときだけ）
    if env::var_os("CARGO_FEATURE_WEBVIEW_UI").is_some() {
        embed_approval_ui();
    }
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

/// 承認と解錠の画面のビルドの出力（`web/dist-approval/`）を埋め込む表を、`OUT_DIR/approval_assets.rs` に書く
/// （#67。設計は `docs/design/67-webview2-approval.md` の 5-2）。
///
/// - 埋め込むファイルは、Vite のマニフェスト（`.vite/manifest.json`）の `file`・`css`・`assets` と、入口の
///   `approval.html`（マニフェストの `file` は HTML ではなく JS を指すので、出力のフォルダから直接足す）
/// - 出力のフォルダ・入口・マニフェストが指すファイルのどれかが無ければ、ビルドを失敗させる（画面の無い
///   実行ファイルを作らない）
/// - 入口の HTML にインラインのスクリプト・スタイルがあれば失敗させる（CSP で読めないため）
///
/// 出力のフォルダは、環境変数 `SERK_APPROVAL_UI_DIR` で変えられる（既定はリポジトリの `web/dist-approval`）。
fn embed_approval_ui() {
    /// 入口の HTML（`src/webview.rs` の `ENTRY_PATH` と同じ名前。食い違いはそちらの const の検査で止まる）
    const ENTRY: &str = "approval.html";

    println!("cargo:rerun-if-env-changed=SERK_APPROVAL_UI_DIR");
    let dir = env::var_os("SERK_APPROVAL_UI_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(var("CARGO_MANIFEST_DIR"))
                .join("..")
                .join("..")
                .join("web")
                .join("dist-approval")
        });
    // フォルダの中が変わったら、埋め込み直す
    println!("cargo:rerun-if-changed={}", dir.display());
    let manifest_path = dir.join(".vite").join("manifest.json");
    let manifest = std::fs::read_to_string(&manifest_path).unwrap_or_else(|e| {
        panic!(
            "承認の画面のビルドの出力がありません（{}: {e}）。web/ で `bun install --frozen-lockfile` と \
             `bun run build:approval` を流してから、feature webview-ui でビルドしてください",
            manifest_path.display()
        )
    });
    let manifest: serde_json::Value = serde_json::from_str(&manifest)
        .unwrap_or_else(|e| panic!("{} を解釈できません: {e}", manifest_path.display()));
    let entries = manifest
        .as_object()
        .unwrap_or_else(|| panic!("{} がオブジェクトではありません", manifest_path.display()));

    let mut files: Vec<String> = vec![ENTRY.to_string()];
    let mut entry_found = false;
    for (key, chunk) in entries {
        if chunk["isEntry"].as_bool() == Some(true) && chunk["src"].as_str() == Some(ENTRY) {
            entry_found = true;
        }
        let file = chunk["file"]
            .as_str()
            .unwrap_or_else(|| panic!("マニフェストの {key} に file がありません"));
        files.push(file.to_string());
        for list in ["css", "assets"] {
            for f in chunk[list].as_array().into_iter().flatten() {
                let f = f.as_str().unwrap_or_else(|| {
                    panic!("マニフェストの {key} の {list} が文字列ではありません")
                });
                files.push(f.to_string());
            }
        }
    }
    assert!(
        entry_found,
        "マニフェストに入口（{ENTRY}）がありません（{}）",
        manifest_path.display()
    );
    files.sort();
    files.dedup();
    // シンボリックリンクなどで出力のフォルダの外を指すファイルは埋め込まない
    let root = dir
        .canonicalize()
        .unwrap_or_else(|e| panic!("{} を解決できません: {e}", dir.display()));

    let mut table = String::from(
        "// build.rs が書いた、承認と解錠の画面の埋め込み（#67）。手で直さない\n\
         /// 入口の HTML のパス。\n\
         pub const APPROVAL_ENTRY: &str = \"/approval.html\";\n\
         /// 埋め込んだファイル。\n\
         pub const APPROVAL_ASSETS: &[Asset] = &[\n",
    );
    for f in &files {
        // 出力のフォルダの中の相対パスだけを受け付ける
        assert!(
            !f.is_empty()
                && !f.starts_with('/')
                && !f.contains("..")
                && !f.contains('\\')
                && f.split('/').all(|p| !p.is_empty()),
            "埋め込むファイルのパスが相対パスではありません（{f}）"
        );
        let path = dir.join(f);
        let canonical = path
            .canonicalize()
            .unwrap_or_else(|e| panic!("埋め込むファイルがありません（{}: {e}）", path.display()));
        assert!(
            canonical.starts_with(&root) && canonical.is_file(),
            "埋め込むファイルが出力のフォルダの外にあるか、ファイルではありません（{f} → {}）",
            canonical.display()
        );
        let mime = mime_of(f);
        if f == ENTRY {
            let html = std::fs::read_to_string(&canonical)
                .unwrap_or_else(|e| panic!("{} を読めません: {e}", canonical.display()));
            check_no_inline(&html);
        }
        table.push_str(&format!(
            "    Asset {{ path: {:?}, mime: {:?}, body: include_bytes!({:?}) }},\n",
            format!("/{f}"),
            mime,
            canonical.display().to_string(),
        ));
    }
    table.push_str("];\n");
    let out = PathBuf::from(var("OUT_DIR")).join("approval_assets.rs");
    std::fs::write(&out, table).unwrap_or_else(|e| panic!("{} を書けません: {e}", out.display()));
}

/// 拡張子から `Content-Type` を決める。知らない拡張子は失敗させる（埋め込む物を増やすときに決める）。
fn mime_of(file: &str) -> &'static str {
    let ext = file.rsplit_once('.').map(|(_, e)| e).unwrap_or("");
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => panic!("埋め込む種類が決まっていない拡張子です（{file}）"),
    }
}

/// 入口の HTML に、CSP（`script-src 'self'; style-src 'self'`）で読めないインラインのスクリプト・スタイル・
/// イベント属性が無いことを確かめる。
fn check_no_inline(html: &str) {
    let lower = html.to_ascii_lowercase();
    assert!(
        !lower.contains("<style") && !lower.contains(" style="),
        "approval.html にインラインのスタイルがあります"
    );
    let mut rest = lower.as_str();
    while let Some(i) = rest.find("<script") {
        let tag_end = rest[i..]
            .find('>')
            .map(|j| i + j)
            .unwrap_or_else(|| panic!("approval.html の script の閉じが見つかりません"));
        assert!(
            rest[i..tag_end].contains(" src="),
            "approval.html にインラインのスクリプトがあります"
        );
        rest = &rest[tag_end..];
    }
    for attr in [" onload=", " onerror=", " onclick="] {
        assert!(
            !lower.contains(attr),
            "approval.html にイベント属性（{attr}）があります"
        );
    }
}
