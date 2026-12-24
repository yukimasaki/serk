#!/usr/bin/env python3
"""公開できない情報の形（個人のホームのパス、メールアドレス、内部のアドレスなど）を検査する（#406）。

見つけたら、場所と種類を出して終了コード 1 で終わる。CI のログも公開されるので、見つけた値は出さない（ファイル名の
中にあれば伏せる）。

    check-public-info.py files                 追跡しているファイル（作業ツリー）とパス
    check-public-info.py staged                ステージした変更の追加行とパス
    check-public-info.py commits BASE..HEAD    コミットごとの追加行・パス・メッセージ
    check-public-info.py text [FILE...]        Issue や PR に投稿する前の文（省略すると標準入力）
    check-public-info.py ci                    GitHub Actions の実行に合わせて、上の files と commits、PR のタイトルと本文
                                               （手で流したときは、今のブランチの全部のコミット）

見るのは形だけなので、人やマシンの名前そのものは見つけられない。ほかの限界は docs/ci.md にある。例外は
scripts/public-info-exceptions.toml に理由を付けて書く。
"""

import fnmatch
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXCEPTIONS = Path(__file__).resolve().parent / "public-info-exceptions.toml"
ZERO = re.compile(r"0+")

# 例示に使ってよいユーザー名。runner は GitHub の hosted の runner。
NAMES = r"(?:runner|user|username|you|your-name|example|someone|dev)"
PLACEHOLDER = NAMES + r"(?![\w.-])"
SEP = r"(?:\\+|/)"
OCTET = r"(?:25[0-5]|2[0-4]\d|1?\d?\d)"

RULES = {
    "home-path": (
        "個人のホームのパス",
        re.compile(
            rf"(?:(?<![\w.~}}-])/home/|(?<![\w.~}}-])/Users/|(?<![A-Za-z0-9])[A-Za-z]:{SEP}Users{SEP}"
            rf"|/mnt/[a-z]/Users/|\bwsl(?:\.localhost|\$){SEP}[^\s/\\]+{SEP}home{SEP})(?!{PLACEHOLDER})(?P<value>[^\W_][\w.-]*)"
            # パスの区切りを - に替えたフォルダの名前（パスからフォルダの名前を作る道具がある）
            rf"|(?<=[/\\])(?:-home|(?:[a-z]-)?-Users)-(?!{NAMES}(?![\w.]))(?P<folder>[^\W_][\w.-]*)",
            re.IGNORECASE,
        ),
    ),
    "email": (
        "メールアドレス",
        re.compile(
            r"(?<![\w.+-])(?!(?:noreply|git)@github\.com(?![\w-]|\.\w))(?P<value>[\w.+-]+@(?!(?:[\w-]+\.)*example\.(?:com|org|net)(?![\w-]|\.\w))"
            r"(?!(?:[\w-]+\.)*(?:example|test|invalid|localhost)(?![\w-]|\.\w))"
            r"(?!users\.noreply\.github\.com(?![\w-]|\.\w))"
            r"(?:[\w-]+\.)+[a-z]{2,24})(?![\w-])",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    "private-address": (
        "LAN か tailnet のアドレス",
        re.compile(
            rf"(?<![\w.])(?P<value>(?:192\.168|10\.{OCTET}|172\.(?:1[6-9]|2\d|3[01])"
            rf"|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))\.{OCTET}\.{OCTET}(?![\w]|\.\d)"
            # - の途中から読み直さない（- の続く長い行で遅くなるため）
            r"|(?<!-)(?:[a-z0-9-]+\.)+ts\.net(?![\w-]))",
            re.IGNORECASE | re.ASCII,
        ),
    ),
    "machine-name": (
        "Windows のマシン名",
        re.compile(
            r"(?<![\w-])(?P<value>(?:DESKTOP|LAPTOP)-[A-Z0-9]{6,8}|[A-Za-z][A-Za-z0-9]{2,11}-PC)(?![\w-])",
            re.ASCII,
        ),
    ),
    "credential": (
        "トークンか鍵",
        re.compile(
            r"(?<!\w)(?:(?<!-)|(?=-----BEGIN ))(?P<value>gh[pousr]_[A-Za-z0-9]{36,}|github_pat_\w{40,}|(?:AKIA|ASIA)[0-9A-Z]{16}"
            # 見出しだけの文字列や短いダミーは見逃す（鍵の形式を見分けるコードとテストのため）
            r"|-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----(?=\s*$|(?:\\+[rn]|\s)*[A-Za-z0-9+/=]{40})"
            r"|xox[abceprs]-[\w-]{20,}|sk-(?:ant|proj)-[\w-]{20,}|[rs]k_live_[A-Za-z0-9]{16,}|AIza[\w-]{35})",
            re.ASCII,
        ),
    ),
    "agent-session": (
        "エージェントのセッションの URL",
        re.compile(r"(?P<value>claude\.ai/code/session_\w+)", re.ASCII),
    ),
}


class CheckError(Exception):
    """検査を終えられない。通さずに止める。"""


def value_group(match):
    """見つけた値のグループの名前（規則の中に、値の書き方が 2 つあるものがある）。"""
    return "folder" if match.groupdict().get("folder") is not None else "value"


def shown(path):
    """ログに出してよいファイル名。見つかる値を伏せ、改行などの出せない文字を替える。"""
    text = "/" + path
    hidden = set()
    for _, pattern in RULES.values():
        for match in pattern.finditer(text):
            hidden.update(range(*match.span(value_group(match))))
    out = ""
    for index, char in enumerate(text):
        if index not in hidden:
            out += char if char.isprintable() else "?"
        elif index - 1 not in hidden:
            out += "***"
    return out[1:]


class Exceptions:
    """理由を付けた例外。`path`・`rule` と、あれば `value`（正規表現の全体一致）が合うものを見逃す。"""

    def __init__(self, entries):
        self.entries = []
        for entry in entries:
            unknown = set(entry) - {"path", "rule", "value", "reason"}
            if unknown or not entry.get("path") or not str(entry.get("reason", "")).strip():
                raise CheckError(f"例外の書き方が違います（path・rule・reason が要ります）: {entry}")
            if entry.get("rule") not in RULES:
                raise CheckError(f"例外の rule がありません: {entry.get('rule')}")
            value = re.compile(entry["value"]) if "value" in entry else None
            self.entries.append((entry, value))
        self.used = set()

    @classmethod
    def load(cls, path=EXCEPTIONS):
        with open(path, "rb") as file:
            return cls(tomllib.load(file).get("exception", []))

    def allow(self, path, rule, value):
        allowed = False
        for index, (entry, pattern) in enumerate(self.entries):
            if (
                entry["rule"] == rule
                and fnmatch.fnmatchcase(path, entry["path"])
                and (pattern is None or pattern.fullmatch(value))
            ):
                self.used.add(index)
                allowed = True
        return allowed

    def unused(self):
        return [e for i, (e, _) in enumerate(self.entries) if i not in self.used]


class Checker:
    def __init__(self, exceptions):
        self.exceptions = exceptions
        self.found = []
        self.scope = []

    def line(self, where, text, path=None):
        """`path` は例外を選ぶためのファイル。メッセージや投稿の文には例外を使わない。"""
        for rule, (label, pattern) in RULES.items():
            for match in pattern.finditer(text):
                if path is not None and self.exceptions.allow(path, rule, match[value_group(match)]):
                    continue
                self.found.append((where, rule, label))

    def text(self, where, text):
        for number, line in enumerate(text.splitlines(), 1):
            self.line(f"{where}:{number}", line)

    def path(self, where, path):
        self.line(f"{where}{shown(path)}（ファイル名）", "/" + path, path)

    def report(self):
        if self.scope:
            print("見た範囲: " + "、".join(self.scope))
        for where, rule, label in dict.fromkeys(self.found):
            print(f"✖ {where}: {label}（{rule}）")
        if self.found:
            print(
                "\n公開できない情報の形が見つかりました（値は表示していません）。"
                "例示には example.com や /home/user を使ってください。\n"
                "コミットは、足した行を消すコミットを重ねても履歴に残ります。コミットを作り直してください。\n"
                "公開してよいものは、理由を付けて scripts/public-info-exceptions.toml に足してください。"
            )
        return bool(self.found)


def git(*args, cwd=None):
    result = subprocess.run(["git", *args], cwd=cwd or ROOT, capture_output=True)
    if result.returncode:
        raise CheckError(f"git {args[0]} に失敗しました: {result.stderr.decode(errors='replace').strip()}")
    return result.stdout


def check_files(checker, root):
    paths = git("ls-files", "-z", cwd=root).split(b"\0")[:-1]
    checker.scope.append(f"追跡しているファイル {len(paths)} 個")
    for raw in paths:
        path = os.fsdecode(raw)
        checker.path("", path)
        place = shown(path)
        full = Path(root, path)
        if full.is_symlink():
            data = os.fsencode(os.readlink(full))
        elif full.is_file():
            data = full.read_bytes()
        else:
            continue
        if b"\0" in data:
            continue
        for number, line in enumerate(data.decode("utf-8", "replace").splitlines(), 1):
            checker.line(f"{place}:{number}", line, path)


HUNK = re.compile(r"(@@+) .*\+(\d+)(?:,\d+)? @@+")


def check_diff(checker, where, diff):
    """`-U0` の差分の、追加行とファイル名。マージコミットは、どの親にも無い行だけを見る。"""
    path, place, number, parents, header = None, None, 0, 1, True
    for line in diff.decode("utf-8", "replace").split("\n"):
        if line.startswith("diff --"):
            path, header = None, True
        elif header and line.startswith("+++ "):
            name = line[4:].rstrip("\t")
            path = None if name == "/dev/null" else name.removeprefix("b/")
            if path is not None:
                checker.path(where, path)
                place = shown(path)
        elif hunk := HUNK.match(line):
            header = False
            parents, number = len(hunk[1]) - 1, int(hunk[2])
        elif not header and line[:parents] == "+" * parents:
            checker.line(f"{where}{place}:{number}", line[parents:], path)
            number += 1
        elif not header and "-" not in line[:parents]:
            number += 1


DIFF = ("-c", "core.quotePath=false")
FORMAT = ("-U0", "--no-color", "--no-ext-diff", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/")


def check_commits(checker, revisions, root):
    log = git(
        *DIFF, "log", "--reverse", "--format=%x00%H%x00%B%x00", "--patch", "--diff-merges=combined",
        "--combined-all-paths", *FORMAT, *revisions, "--", cwd=root,
    )
    # はじめの 8000 バイトに NUL のあるファイルは、git がバイナリとして中身を出さない。それより後ろだけにあると、
    # 区切りがずれる（docs/ci.md）。
    parts = log.split(b"\0")[1:]
    checker.scope.append(f"コミット {len(parts) // 3} 個（{' '.join(revisions)}）")
    for commit, message, diff in zip(parts[::3], parts[1::3], parts[2::3], strict=True):
        short = commit.decode()[:10]
        checker.text(f"コミット {short} のメッセージ", message.decode("utf-8", "replace"))
        check_diff(checker, f"コミット {short} の ", diff)


def ci_range(event_name, event, root):
    """実行のきっかけから、見るコミットの範囲。手で流したときは、今のブランチの全部。"""
    if event_name == "pull_request":
        pull = event["pull_request"]
        return [f"{pull['base']['sha']}..{pull['head']['sha']}"]
    if event_name != "push":
        return ["HEAD"]
    before, after = event["before"], event["after"]
    if ZERO.fullmatch(before):
        return [after]
    try:
        git("cat-file", "-e", f"{before}^{{commit}}", cwd=root)
    except CheckError:
        # force push で前のコミットが取れない。今の履歴の全部を見る。
        return [after]
    return [f"{before}..{after}"]


def check_ci(checker, root):
    event_name = os.environ["GITHUB_EVENT_NAME"]
    event = json.loads(Path(os.environ["GITHUB_EVENT_PATH"]).read_text("utf-8"))
    check_files(checker, root)
    check_commits(checker, ci_range(event_name, event, root), root)
    if event_name == "pull_request":
        pull = event["pull_request"]
        checker.text("PR のタイトル", pull["title"])
        checker.text("PR の本文", pull["body"] or "")
        checker.scope.append("PR のタイトルと本文")


def main(args, root=ROOT, exceptions=None):
    mode, rest = (args[0], args[1:]) if args else (None, [])
    exceptions = exceptions or Exceptions.load()
    checker = Checker(exceptions)
    if mode == "files" and not rest:
        check_files(checker, root)
    elif mode == "staged" and not rest:
        check_diff(checker, "", git(*DIFF, "diff", "--cached", *FORMAT, cwd=root))
        checker.scope.append("ステージした変更")
    elif mode == "commits" and rest:
        check_commits(checker, rest, root)
    elif mode == "text":
        for name in rest or ["-"]:
            data = sys.stdin.buffer.read() if name == "-" else Path(name).read_bytes()
            checker.text("標準入力" if name == "-" else name, data.decode("utf-8", "replace"))
    elif mode == "ci" and not rest:
        check_ci(checker, root)
    else:
        print(__doc__, file=sys.stderr)
        return 2
    failed = checker.report()
    if mode in ("files", "ci"):
        for entry in exceptions.unused():
            print(f"✖ 使われていない例外です。消してください: {entry['path']}（{entry['rule']}）")
            failed = True
    if not failed:
        print("公開できない情報の形は見つかりませんでした。")
    return int(failed)


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except (CheckError, OSError, KeyError, ValueError) as error:
        print(f"検査を終えられませんでした: {error}", file=sys.stderr)
        sys.exit(2)
