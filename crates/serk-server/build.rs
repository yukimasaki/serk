//! `web/dist` の中身や `migrations/` が変わったら `serk-server` を再コンパイルさせる。
//!
//! `rust-embed` は埋め込んだファイルしか Cargo に依存先として知らせない。`web/dist` が無い状態で
//! 一度ビルドすると、あとから WebUI をビルドしても再コンパイルされず、プレースホルダが残る。
//! そこで、ファイルを埋め込むビルド（release など）では `web/dist` を見張り、
//! ファイル一覧・大きさ・更新時刻から作った指紋を環境変数で渡して、変わったときに再コンパイルさせる。

use std::collections::hash_map::DefaultHasher;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // `sqlx::migrate!` は stable Rust ではマイグレーションの追加を Cargo に知らせない。
    // ディレクトリを見張らせ、SQL を足しただけでも再コンパイルして新しいマイグレーションを埋め込む。
    println!("cargo:rerun-if-changed=migrations");

    // debug_assertions が有効なビルドでは、rust-embed はファイルを埋め込まず実行時にディスクから読む。
    // 再コンパイルは要らないので、見張らない（dist が無いあいだ毎回再コンパイルされるのを避ける）。
    if std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some() {
        println!("cargo:rustc-env=SERK_WEB_DIST_FINGERPRINT=runtime");
        return;
    }

    let manifest_dir = PathBuf::from(std::env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let dist = manifest_dir.join("../../web/dist");

    // ディレクトリを指定すると、Cargo は中のファイルの更新時刻をすべて見る。
    // 存在しないパスを指定した場合、Cargo は毎回このスクリプトを流し直してクレートを再コンパイルする。
    // dist が無いままの release ビルドは毎回再コンパイルになるが、後から作った dist を確実に埋め込める。
    println!("cargo:rerun-if-changed={}", dist.display());

    let mut hasher = DefaultHasher::new();
    let mut entries = Vec::new();
    collect(&dist, &dist, &mut entries);
    entries.sort();
    entries.hash(&mut hasher);
    println!(
        "cargo:rustc-env=SERK_WEB_DIST_FINGERPRINT={:016x}",
        hasher.finish()
    );
}

fn collect(root: &Path, dir: &Path, out: &mut Vec<(String, u64, u128)>) {
    let Ok(read_dir) = fs::read_dir(dir) else {
        return;
    };
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if meta.is_dir() {
            collect(root, &path, out);
        } else {
            let rel = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .into_owned();
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            out.push((rel, meta.len(), mtime));
        }
    }
}
