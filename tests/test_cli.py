"""CLI のテスト。ファイルは tempfile の一時ディレクトリ内だけで扱う。"""

import io
import os
import tempfile
import unittest

from grepix.cli import main


def run(argv, stdin_text=""):
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, stdin=io.StringIO(stdin_text), stdout=out, stderr=err)
    return code, out.getvalue(), err.getvalue()


class CliTest(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = self._tmp.name

    def write(self, name, content):
        path = os.path.join(self.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    def test_stdin_ok(self):
        self.assertEqual(run([], "hello\n"), (0, "OK\n", ""))
        self.assertEqual(run(["-"], "hello\n")[0], 0)

    def test_stdin_ng(self):
        code, out, _ = run([], "x\nserver 192.0.2.10\n")
        self.assertEqual(code, 1)
        self.assertTrue(out.startswith("NG\n"))
        self.assertIn("2行目", out)

    def test_file_ng_and_input_unchanged(self):
        content = "mail user01@example.com\n"
        path = self.write("in.txt", content)
        code, out, _ = run([path])
        self.assertEqual(code, 1)
        self.assertIn("メールアドレス", out)
        with open(path, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), content)
        self.assertEqual(os.listdir(self.dir), ["in.txt"])  # 別ファイルを作らない

    def test_file_ok(self):
        path = self.write("ok.txt", "nothing here\n")
        self.assertEqual(run([path])[:2], (0, "OK\n"))

    def test_prompt_and_ipv6_via_stdin(self):
        code, out, _ = run([], "Taro@TaromanoMacBook-Air ~ %\nping 2001:db8::1\n")
        self.assertEqual(code, 1)
        for label in ("プロンプトのユーザー名", "プロンプトのホスト名", "IPv6アドレス"):
            self.assertIn(label, out)
        self.assertNotIn("Taro", out)

    def test_allow(self):
        code, out, _ = run(["--allow", "192.0.2.10"], "192.0.2.10\n")
        self.assertEqual((code, out), (0, "OK\n"))

    def test_empty_stdin_is_indeterminate_not_ok(self):
        for text in ("", "   ", "\n", " \t\r\n　\n"):
            with self.subTest(text=repr(text)):
                code, out, _ = run([], text)
                self.assertNotEqual(code, 0)
                self.assertNotIn("OK", out)
                self.assertEqual(code, 2)
                self.assertEqual(out, "判定不能：入力が空です\n")

    def test_empty_file_is_indeterminate_not_ok(self):
        path = self.write("empty.txt", "")
        code, out, _ = run([path])
        self.assertEqual((code, out), (2, "判定不能：入力が空です\n"))
        self.assertNotIn("OK", out)
        blank = self.write("blank.txt", "  \n\n")
        self.assertEqual(run([blank])[0], 2)

    def test_exit_codes(self):
        self.assertEqual(run([], "hello\n")[0], 0)
        self.assertEqual(run([], "192.0.2.10\n")[0], 1)
        self.assertEqual(run([], "")[0], 2)

    def test_missing_file_is_error(self):
        code, out, err = run([os.path.join(self.dir, "missing.txt")])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("エラー", err)

    def test_undecodable_file_is_error(self):
        path = os.path.join(self.dir, "bin.dat")
        with open(path, "wb") as fh:
            fh.write(b"\xff\xfe\x00\x80")
        self.assertEqual(run([path])[0], 2)

    def test_bad_option_is_error(self):
        out, err = io.StringIO(), io.StringIO()
        import contextlib
        with contextlib.redirect_stderr(io.StringIO()):
            code = main(["--nope"], stdin=io.StringIO(""), stdout=out, stderr=err)
        self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
