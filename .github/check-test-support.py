"""承認を自動で通すテストの部品（serk-win-agent の feature `test-support`）が、配布物に入らないことを確かめる。"""

import json
import pathlib
import subprocess
import sys
import tomllib

FEATURE = "test-support"
CRATE = "serk-win-agent"
GUARD = '#[cfg(all(feature = "test-support", any(windows, not(debug_assertions))))]\ncompile_error!('
# 配布物を作る手順。ここで feature を有効にしない。
RELEASE_FILES = [".github/workflows/release.yml", "Dockerfile", "third-party/generate.mjs", "installer", "scripts"]
# テストの部品を使う実行ファイルに残る文字列。`service/test_support.rs` の MARKER と同じ。
MARKER = b"serk-test-support: approvals are automatic"
# この検査を呼ぶ行だけは、feature の名前を含んでよい。
SELF = b"check-test-support.py"


def fail(message):
    sys.exit(f"check-test-support: {message}")


def check_source():
    root = pathlib.Path(".")
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"]))
    for package in metadata["packages"]:
        for name, enables in package["features"].items():
            if name != FEATURE and any(FEATURE in e for e in enables):
                fail(f"{package['name']} の feature {name} が {FEATURE} を有効にしています")
        # 開発用の依存は、配布する実行ファイルには入らない（resolver 3）
        for dep in package["dependencies"]:
            if dep["name"] == CRATE and FEATURE in dep["features"] and dep["kind"] != "dev":
                fail(f"{package['name']} が {FEATURE} を有効にしています")
        if package["name"] != CRATE:
            continue
        # 使ってよいのは、`cargo build` の既定でビルドされない対象だけ
        for target in package["targets"]:
            if FEATURE in target.get("required-features", []) and not set(target["kind"]) <= {"example", "test"}:
                fail(f"実行ファイル {target['name']} が {FEATURE} を使っています")
    if GUARD not in (root / f"crates/{CRATE}/src/lib.rs").read_text(encoding="utf-8"):
        fail("Windows 向けと release のビルドを止める compile_error! がありません")
    if MARKER.decode() not in (root / f"crates/{CRATE}/src/service/test_support.rs").read_text(encoding="utf-8"):
        fail("実行ファイルの検査で探す文字列が、test_support.rs にありません")
    for name in RELEASE_FILES:
        path = root / name
        for file in [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file()):
            text = file.read_bytes().replace(SELF, b"")
            if b"--all-features" in text or FEATURE.encode() in text:
                fail(f"{file} が {FEATURE} を有効にしています")
    # `debug-assertions` を有効にした release では、上の compile_error! が働かない
    for name in ["Cargo.toml", ".cargo/config.toml", ".cargo/config"]:
        path = root / name
        profiles = tomllib.loads(path.read_text(encoding="utf-8")).get("profile", {}) if path.is_file() else {}
        for profile, values in profiles.items():
            if profile not in {"dev", "test"} and values.get("debug-assertions"):
                fail(f"{name} の profile {profile} が debug-assertions を有効にしています")


def check_binaries(paths, expected):
    for path in paths:
        if (MARKER in pathlib.Path(path).read_bytes()) != expected:
            fail(f"{path} に、テストの部品が{'ありません' if expected else '入っています'}")


if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["--exe"]:
        check_binaries(args[1:], False)
    elif args[:1] == ["--harness"]:
        # 探す文字列が、テスト用の実行ファイルには本当に残ることを確かめる（検査が空振りしないように）
        check_binaries(args[1:], True)
    else:
        check_source()
