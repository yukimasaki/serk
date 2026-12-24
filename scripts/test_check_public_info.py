"""check-public-info.py のテスト（`python3 scripts/test_check_public_info.py`）。

このファイルも検査を通るので、見つけるべき例は、続けて書かずに組み立てる。
"""

import contextlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
SCRIPT = Path(__file__).resolve().parent / "check-public-info.py"
spec = importlib.util.spec_from_file_location("check_public_info", SCRIPT)
check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check)

NAME = "taro"
HOME = "/home/" + NAME
MAIL = NAME + "@" + "company.jp"
FOUND = {
    "home-path": [
        HOME, HOME + "/repo", "path=" + HOME, "/Users/" + NAME + "/x", "C:" + "\\Users\\" + NAME,
        "C:" + "\\\\Users\\\\" + NAME, "c:/users/" + NAME, "/mnt/c/Users/" + NAME, "`" + HOME + "`",
        "場所は" + "、" + HOME, "file://" + HOME, "/home/" + "runner2", "C:" + "\\Users\\" + "山田",
        "//wsl.localhost/Ubuntu-24.04" + HOME, "\\\\wsl.localhost\\Ubuntu\\home\\" + NAME, "\\\\wsl$\\Ubuntu\\home\\" + NAME,
        "\\\\\\\\wsl$\\\\Ubuntu\\\\home\\\\" + NAME, "projects/-home-" + NAME + "-repos-x", "projects/C--Users-" + NAME, "/-Users-" + NAME + "-x",
    ],
    "email": [
        MAIL, "<" + MAIL + ">", "連絡先は" + MAIL + "です", "a.b+c@" + "mail.company.co.jp", NAME + "@" + "example.com.evil.jp",
        NAME + "@" + "myexample.com", "1+" + NAME + "@" + "noreply.github.com", NAME + ".noreply@" + "github.com", "noreply@" + "github.com.evil.jp",
        "git@" + "github.com.evil.jp", "my.git@" + "github.com",
    ],
    "private-address": [
        "192.168" + ".10.20", "10." + "1.2.3", "172." + "31.0.1", "100." + "100.1.2", "http://192.168" + ".1.5:8080/",
        "pc.tail1234" + ".ts.net", "末尾は 10." + "1.2.3.",
    ],
    "machine-name": ["DESKTOP-" + "AB12CD3", "taro-" + "PC", "Machine name: 'taro-" + "PC'"],
    "credential": ["ghp_" + "a1" * 18, "github_pat_" + "a" * 50, "AKIA" + "A1" * 8, "sk-ant-" + "a" * 30,
        "-----BEGIN " + "PRIVATE KEY-----", "-----BEGIN OPENSSH " + "PRIVATE KEY-----", "-----BEGIN PGP " + "PRIVATE KEY BLOCK-----",
        '"key": "-----BEGIN ' + "PRIVATE KEY-----\\n" + "Ab1/" * 16 + '\\n"'],
    "agent-session": ["https://claude.ai/code/" + "session_01abc"],
}
CLEAN = [
    "/home/user/x", "/home/runner/work/serk", "/Users/you/x", r"C:\Users\<利用者>\x", "/home/$USER", "/home/", "/home/*",
    "$HOME/home/", "https://app.example.test/home/dashboard", "~/home/dashboard", "/homepage/x",
    "dev@example.com", "User@Example.COM", "a@sub.example.org", "a@b.test", "1+a@users.noreply.github.com", "GitHub <noreply@github.com>",
    "eslint@10.16.0", "actions/checkout@v4", "@types/node", "git@github", "10.16.0", "10.0.1", "1.10.2.3.4",
    "192.169.1.1", "203.0.113.7", "127.0.0.1", "100.20.1.2", "172.32.0.1", "<host>.<tailnet>.ts.net", "chrome.storage.local",
    "PC", "WSL2-PC1", "ghp_test", "ghp_abcdef123456", "sk-ant-", "claude.ai/code",
    "git@github.com:org/repo.git", "//wsl.localhost/Ubuntu/home/user/x", "//wsl.localhost/Ubuntu/etc", "projects/-home-user-repos-x",
    "nav-home-button", "--home-dir", "-----BEGIN PUBLIC KEY-----", 'k.startsWith("-----BEGIN PRIVATE KEY-----")', r"-----BEGIN PRIVATE KEY-----\ndummy\n", "-----BEGIN CERTIFICATE-----", "-" * 80,
]


def rules(text):
    checker = check.Checker(check.Exceptions([]))
    checker.text("x", text)
    return {rule for _, rule, _ in checker.found}


class Rules(unittest.TestCase):
    def test_found(self):
        for rule, samples in FOUND.items():
            for sample in samples:
                self.assertEqual(rules(sample), {rule}, sample)

    def test_clean(self):
        for sample in CLEAN:
            self.assertEqual(rules(sample), set(), sample)

    def test_the_value_is_not_shown(self):
        checker = check.Checker(check.Exceptions([]))
        checker.text("x", MAIL + " " + HOME)
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertTrue(checker.report())
        self.assertNotIn(NAME, out.getvalue())
        self.assertIn("x:1", out.getvalue())


    def test_a_value_in_a_file_name_is_hidden(self):
        for path, expected in [
            ("logs/taro-" + "PC.txt", "logs/***.txt"), (HOME[1:] + "/x", "home/***/x"), ("a/" + MAIL, "a/***"),
            ("x/-home-" + NAME + "-repos/y", "x/-home-***/y"), ("docs/ci.md", "docs/ci.md"), ("a\n::error::\udcff", "a?::error::?"),
        ]:
            self.assertEqual(check.shown(path), expected)

    def test_long_lines_are_fast(self):
        start = time.perf_counter()
        for unit in ["-", "a-", "a.", "-a.", "a@", "a@a.", "/home/", "wsl$/a", "-----BEGIN A "]:
            rules(unit * (60000 // len(unit)))
        self.assertLess(time.perf_counter() - start, 10)


class ExceptionList(unittest.TestCase):
    ENTRY = {"path": "a/*.txt", "rule": "email", "value": ".*@company[.]jp", "reason": "例"}

    def test_scope(self):
        allow = check.Exceptions([self.ENTRY]).allow
        self.assertTrue(allow("a/b.txt", "email", MAIL))
        self.assertFalse(allow("b/b.txt", "email", MAIL))
        self.assertFalse(allow("a/b.txt", "home-path", MAIL))
        self.assertFalse(allow("a/b.txt", "email", MAIL + ".evil"))

    def test_invalid(self):
        for change in [{"reason": " "}, {"rule": "nothing"}, {"path": ""}, {"extra": 1}]:
            with self.assertRaises(check.CheckError):
                check.Exceptions([{**self.ENTRY, **change}])

    def test_messages_have_no_exceptions(self):
        checker = check.Checker(check.Exceptions([{**self.ENTRY, "path": "*"}]))
        checker.text("コミットのメッセージ", MAIL)
        self.assertTrue(checker.found)


class Repository(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("最初", {"a.txt": "a\n"})

    def git(self, *args):
        identity = ["-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null"]
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        return subprocess.run(["git", *identity, *args], cwd=self.root, env=env, check=True, capture_output=True, text=True).stdout.strip()

    def write(self, files):
        for name, content in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content)
        self.git("add", "-A")

    def commit(self, message, files):
        self.write(files)
        self.git("commit", "-q", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_check(self, *args, entries=()):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = check.main(list(args), self.root, check.Exceptions(entries))
        self.assertNotIn(HOME, out.getvalue())
        self.assertNotIn(MAIL, out.getvalue())
        return code, out.getvalue()

    def test_files(self):
        self.assertEqual(self.run_check("files")[0], 0)
        self.write({"dir/b.txt": "ok\n" + HOME + "\n", "bin": "\0" + MAIL})
        code, out = self.run_check("files")
        self.assertEqual(code, 1)
        self.assertIn("dir/b.txt:2", out)
        self.assertNotIn("bin", out)

    def test_symlink_target(self):
        os.symlink(HOME + "/x", self.root / "link")
        self.git("add", "-A")
        self.assertEqual(self.run_check("files")[0], 1)

    def test_unused_exception(self):
        entry = {"path": "a.txt", "rule": "email", "reason": "例"}
        self.assertEqual(self.run_check("files", entries=[entry])[0], 1)
        self.write({"a.txt": MAIL})
        self.assertEqual(self.run_check("files", entries=[entry])[0], 0)

    def test_staged(self):
        self.write({"a.txt": "a\nb\n" + MAIL + "\n"})
        code, out = self.run_check("staged")
        self.assertEqual(code, 1)
        self.assertIn("a.txt:3", out)
        self.commit("足した", {})
        # 前からある行と、消した行は見ない。
        self.write({"a.txt": "a\nb\n"})
        self.assertEqual(self.run_check("staged")[0], 0)

    def test_a_removed_line_stays_in_the_history(self):
        self.commit("足した", {"b.txt": "x\ny\n" + HOME + "\n"})
        self.commit("消した", {"b.txt": "x\ny\n"})
        self.assertEqual(self.run_check("files")[0], 0)
        code, out = self.run_check("commits", self.base + "..HEAD")
        self.assertEqual(code, 1)
        self.assertIn("b.txt:3", out)

    def test_message_and_path(self):
        self.commit("件名\n\n本文 " + MAIL, {})
        self.assertIn("メッセージ:3", self.run_check("commits", self.base + "..HEAD")[1])
        head = self.git("rev-parse", "HEAD")
        self.commit("ok", {"logs/taro-" + "PC": "x\n"})
        checker = check.Checker(check.Exceptions([]))
        check.check_commits(checker, [head + "..HEAD"], self.root)
        self.assertEqual({rule for _, rule, _ in checker.found}, {"machine-name"})

    def test_a_file_name_is_not_shown(self):
        files = {"logs/taro-" + "PC.txt": MAIL + "\n", "x" + HOME + "/a": "x\n", MAIL: "x\n", "-home-" + NAME + "-x/a": "x\n"}
        self.write(files)
        staged = self.run_check("staged")
        self.commit("足した", {})
        for code, out in [staged, self.run_check("files"), self.run_check("commits", self.base + "..HEAD")]:
            self.assertEqual(code, 1)
            self.assertNotIn(NAME, out)
            self.assertIn("logs/***.txt（ファイル名）", out)
            self.assertIn("logs/***.txt:1", out)

    def test_a_line_added_only_by_a_merge(self):
        self.git("switch", "-q", "-c", "side")
        self.commit("side", {"a.txt": "side\n"})
        self.git("switch", "-q", "main")
        tip = self.commit("main", {"a.txt": "main\n", "old.txt": "x\n"})
        with contextlib.suppress(subprocess.CalledProcessError):
            self.git("merge", "-q", "side")
        self.commit("merge", {"a.txt": "main\nside\n" + HOME + "\n"})
        self.assertEqual(len(self.git("rev-list", "--parents", "-1", "HEAD").split()), 3)
        code, out = self.run_check("commits", tip + "..HEAD")
        self.assertEqual(code, 1)
        self.assertIn("a.txt:3", out)

    def ci(self, name, event, entries=()):
        path = self.root / ".git" / "event.json"
        path.write_text(json.dumps(event))
        with mock.patch.dict(os.environ, {"GITHUB_EVENT_NAME": name, "GITHUB_EVENT_PATH": str(path)}):
            return self.run_check("ci", entries=entries)

    def test_ci(self):
        head = self.commit("ok", {"b.txt": "x\n"})
        pull = {"base": {"sha": self.base}, "head": {"sha": head}, "title": "題", "body": None}
        self.assertEqual(self.ci("pull_request", {"pull_request": pull})[0], 0)
        self.assertEqual(self.ci("pull_request", {"pull_request": {**pull, "body": "a\n" + MAIL}})[0], 1)
        self.assertEqual(self.ci("pull_request", {"pull_request": {**pull, "title": HOME}})[0], 1)
        self.assertEqual(self.ci("workflow_dispatch", {})[0], 0)
        bad = self.commit("足した", {"b.txt": HOME + "\n"})
        fixed = self.commit("消した", {"b.txt": "x\n"})
        self.assertEqual(self.ci("push", {"before": head, "after": fixed})[0], 1)
        self.assertEqual(self.ci("push", {"before": fixed, "after": fixed})[0], 0)
        # 前のコミットが無い（force push、最初の push）ときは、全部を見る。
        for before in ["0" * 40, "1" * 40]:
            self.assertEqual(self.ci("push", {"before": before, "after": fixed})[0], 1)
        with self.assertRaises(check.CheckError):
            self.ci("pull_request", {"pull_request": {**pull, "base": {"sha": "1" * 40}}})
        self.assertNotEqual(bad, fixed)
        # 手で流したときは、消した行も含めて全部のコミットを見る。
        code, out = self.ci("workflow_dispatch", {})
        self.assertEqual(code, 1)
        self.assertIn("コミット 4 個（HEAD）", out)
        self.assertIn("コミット 0 個", self.ci("push", {"before": fixed, "after": fixed})[1])
        self.assertIn("コミット 1 個", self.ci("pull_request", {"pull_request": pull})[1])

    def test_text(self):
        body = self.root / "body.md"
        body.write_text("a\n" + HOME)
        self.assertEqual(self.run_check("text", str(body))[0], 1)
        body.write_text("a@example.com")
        self.assertEqual(self.run_check("text", str(body))[0], 0)


if __name__ == "__main__":
    unittest.main()
