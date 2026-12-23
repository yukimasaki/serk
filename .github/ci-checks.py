"""変更パスから CI の検査を選ぶ。両ジョブで同じ規則を使う。"""

import os
import subprocess


ALL_CHECKS = {"rust", "vectors", "licenses", "web", "web_tests", "extension", "agent_flow"}
SHARED_FILES = {
    b"Cargo.toml", b"Cargo.lock", b"package.json", b"bun.lock",
    b"rust-toolchain", b"rust-toolchain.toml",
}
VECTOR_PATHS = (b"crates/serk-core/", b"crates/serk-wasm/", b"web/", b"extension/")


def classify(paths):
    checks = set()
    for path in paths:
        name = path.rsplit(b"/", 1)[-1]
        if (
            name in SHARED_FILES
            or path.startswith((b".github/", b".cargo/", b"third-party/", b"web/scripts/"))
        ):
            return ALL_CHECKS
        if path.startswith(b"docs/") or (path.endswith(b".md") and not path.startswith(VECTOR_PATHS)):
            continue
        if path.startswith(VECTOR_PATHS):
            checks.add("vectors")
        if path.startswith((b"crates/serk-core/", b"crates/serk-wasm/")):
            checks.update(("rust", "web", "web_tests", "extension", "agent_flow"))
        elif path.startswith((b"crates/serk-cli/", b"crates/serk-win-probe/",
                              b"crates/serk-win-setup/")):
            checks.add("rust")
        elif path.startswith(b"crates/serk-win-agent/"):
            checks.update(("rust", "web", "web_tests", "agent_flow"))
        elif path.startswith(b"crates/serk-server/"):
            checks.update(("rust", "web", "web_tests", "extension", "agent_flow"))
        elif path.startswith(b"web/"):
            checks.update(("web", "web_tests", "extension", "agent_flow"))
        elif path.startswith(b"extension/"):
            checks.update(("web_tests", "extension", "agent_flow"))
        else:
            return ALL_CHECKS
    return checks


def select_checks():
    if os.environ["GITHUB_EVENT_NAME"] != "pull_request":
        return ALL_CHECKS
    base = os.environ.get("BASE_SHA")
    head = os.environ.get("HEAD_SHA")
    if not base or not head:
        return ALL_CHECKS
    try:
        # NUL 区切りでパスを読み、リネームは削除と追加の両方として扱う。
        paths = subprocess.check_output([
            "git", "diff", "--name-only", "--no-renames", "-z", f"{base}...{head}", "--",
        ])
    except (OSError, subprocess.CalledProcessError):
        print("PR の差分を取得できなかったため、全検査を実行します。")
        return ALL_CHECKS
    return classify(paths.split(b"\0")[:-1])


if __name__ == "__main__":
    checks = select_checks()
    print("実行対象:", ", ".join(sorted(checks)) or "なし")
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
        for check in sorted(ALL_CHECKS):
            print(f"{check}={'true' if check in checks else 'false'}", file=output)
