"""検出器のテスト。値はすべて架空（予約範囲・予約ドメイン・ダミー値）。"""

import unittest

from grepix import detect as d
from grepix.detect import detect, judge
from grepix.report import format_report, mask


def kinds(text):
    return [f.kind for f in detect(text)]


class IpTest(unittest.TestCase):
    def test_ipv4(self):
        fs = detect("host 192.0.2.10 up")
        self.assertEqual(len(fs), 1)
        self.assertEqual((fs[0].kind, fs[0].line, fs[0].start, fs[0].end, fs[0].text),
                         (d.IP, 1, 6, 15, "192.0.2.10"))

    def test_out_of_range_not_detected(self):
        self.assertEqual(kinds("198.51.100.256"), [])
        self.assertEqual(kinds("999.0.2.1"), [])

    def test_five_octets_not_detected(self):
        self.assertEqual(kinds("1.2.3.4.5"), [])

    def test_trailing_period(self):
        self.assertEqual([f.text for f in detect("at 203.0.113.7.")], ["203.0.113.7"])


class MacTest(unittest.TestCase):
    def test_colon_and_hyphen(self):
        self.assertEqual(kinds("00:00:5E:00:53:01"), [d.MAC])
        self.assertEqual(kinds("00-00-5e-00-53-01"), [d.MAC])

    def test_mixed_separator_not_detected(self):
        self.assertEqual(kinds("00:00:5E-00:53:01"), [])

    def test_too_short(self):
        self.assertEqual(kinds("00:00:5E:00:53"), [])


class EmailTest(unittest.TestCase):
    def test_email(self):
        fs = detect("mail: user01@example.com.")
        self.assertEqual([(f.kind, f.text) for f in fs], [(d.EMAIL, "user01@example.com")])

    def test_no_domain_dot(self):
        # ドットなしはメールではなく user@host として検出される（AtHostTest 参照）
        self.assertNotIn(d.EMAIL, kinds("user01@localhost"))
        self.assertEqual(kinds("user01@localhost"), [d.AT_USER, d.AT_HOST])


class SerialTest(unittest.TestCase):
    def test_labeled(self):
        for text in ("Serial: DUMMY0001", "S/N DUMMY0001", "Serial Number: DUMMY0001", "シリアル番号：DUMMY0001"):
            fs = detect(text)
            self.assertEqual(len(fs), 1, text)
            self.assertEqual(fs[0].text, "DUMMY0001", text)
            self.assertEqual(fs[0].confidence, d.HIGH)

    def test_labeled_without_digit_ignored(self):
        self.assertEqual(kinds("Serial number unknown"), [])

    def test_unlabeled_low_confidence(self):
        fs = detect("id DUMMY1234567890 end")
        self.assertEqual([(f.kind, f.confidence) for f in fs], [(d.SERIAL, d.LOW)])

    def test_unlabeled_needs_mixed_and_length(self):
        self.assertEqual(kinds("ABCDEFGHIJKLMNOP"), [])  # 英字のみ
        self.assertEqual(kinds("1234567890123456"), [])  # 数字のみ
        self.assertEqual(kinds("DUMMY12345"), [])  # 短い

    def test_unlabeled_not_duplicated_on_labeled(self):
        fs = detect("Serial: DUMMY1234567890")
        self.assertEqual(len(fs), 1)
        self.assertEqual(fs[0].confidence, d.HIGH)


class PathTest(unittest.TestCase):
    def test_paths(self):
        self.assertEqual(kinds("/Users/user01/Documents"), [d.USER_PATH])
        self.assertEqual(kinds("cd /home/user01/src"), [d.USER_PATH])
        self.assertEqual(kinds(r"C:\Users\user01\Desktop"), [d.USER_PATH])

    def test_path_at_end_of_line(self):
        self.assertEqual(kinds("/Users/user01"), [d.USER_PATH])

    def test_shared_and_plain_dirs_ignored(self):
        self.assertEqual(kinds("/Users/Shared/foo"), [])
        self.assertEqual(kinds("/usr/local/bin"), [])


class HostnameTest(unittest.TestCase):
    def test_hostnames(self):
        for text in ("user01-MacBook-Pro.local", "user01-MacBook-Air", "user01-iMac.local", "user01-Mac-mini"):
            fs = detect(text)
            self.assertEqual([f.kind for f in fs], [d.HOSTNAME], text)
            self.assertEqual(fs[0].text, text)

    def test_plain_hostname_ignored(self):
        self.assertEqual(kinds("example-host"), [])

    def test_no_hyphen_between_name_and_model(self):
        for text in ("TaromanoMacBook-Air", "TaromanoMacBook-Pro", "TaromanoiMac", "TaromanoMac-mini"):
            fs = detect("host: " + text)
            self.assertEqual([(f.kind, f.text) for f in fs], [(d.HOSTNAME, text)], text)
            self.assertEqual((fs[0].start, fs[0].end), (7, 6 + len(text)), text)

    def test_all_models(self):
        for model in ("MacBook", "MacBook-Air", "MacBook-Pro", "iMac", "iMac-Pro",
                      "Mac-mini", "Mac-Studio", "Mac-Pro"):
            for text in ("Taro-" + model, "Taro" + model, "Taro-" + model + ".local"):
                self.assertEqual(kinds(text), [d.HOSTNAME], text)

    def test_local_suffix(self):
        fs = detect("MacBook-Air.local")  # 名前なしでも .local 付きは対象
        self.assertEqual([f.text for f in fs], ["MacBook-Air.local"])
        self.assertEqual(kinds("Taro-MacBook-Pro-2.local"), [d.HOSTNAME])

    def test_case_insensitive(self):
        self.assertEqual(kinds("taro-macbook-pro.local"), [d.HOSTNAME])

    def test_bare_model_name_not_detected(self):
        # 製品名の言及と区別できないため、前後に何も付かない機種名だけは対象外
        for text in ("MacBook-Pro", "MacBook-Air", "iMac", "Mac-mini", "I use a MacBook-Pro daily"):
            self.assertEqual(kinds(text), [], text)


class PromptTest(unittest.TestCase):
    def test_zsh_prompt_user_and_host(self):
        fs = detect("x_test@host-name dir %")
        self.assertEqual([(f.kind, f.text, f.start, f.end) for f in fs],
                         [(d.PROMPT_USER, "x_test", 1, 6), (d.PROMPT_HOST, "host-name", 8, 16)])

    def test_prompt_with_command_after(self):
        self.assertEqual(kinds("x_test@host-name dir % ls -l"), [d.PROMPT_USER, d.PROMPT_HOST])

    def test_bash_style_prompts(self):
        for text in ("x_test@host-name:~/dir$ ", "x_test@host-name:~$ ls", "[x_test@host-name dir]$ ",
                     "root@host-name:/# "):
            self.assertEqual(kinds(text), [d.PROMPT_USER, d.PROMPT_HOST], text)

    def test_prompt_with_model_hostname_not_duplicated(self):
        fs = detect("Taro@TaromanoMacBook-Air ~ %")
        self.assertEqual([(f.kind, f.text) for f in fs],
                         [(d.PROMPT_USER, "Taro"), (d.PROMPT_HOST, "TaromanoMacBook-Air")])

    def test_prompt_with_dotted_host_not_reported_as_email(self):
        fs = detect("x_test@host-name.local dir %")
        self.assertEqual([(f.kind, f.text) for f in fs],
                         [(d.PROMPT_USER, "x_test"), (d.PROMPT_HOST, "host-name.local")])

    def test_prompt_position_on_later_line(self):
        fs = detect("Last login: today\nx_test@host-name dir %\n")
        self.assertEqual({f.line for f in fs}, {2})

    def test_plain_email_is_not_a_prompt(self):
        self.assertEqual(kinds("user01@example.com"), [d.EMAIL])
        self.assertEqual(kinds("mail user01@example.com now"), [d.EMAIL])

class AtHostTest(unittest.TestCase):
    def test_ssh_user_at_host(self):
        fs = detect("ssh x_test@host-name")
        self.assertEqual([(f.kind, f.text, f.start, f.end) for f in fs],
                         [(d.AT_USER, "x_test", 5, 10), (d.AT_HOST, "host-name", 12, 20)])

    def test_without_prompt_marker(self):
        self.assertEqual(kinds("x_test@host-name dir"), [d.AT_USER, d.AT_HOST])

    def test_trailing_punctuation(self):
        self.assertEqual([f.text for f in detect("ssh x_test@host-name.")], ["x_test", "host-name"])
        self.assertEqual([f.text for f in detect("(x_test@host-name)")], ["x_test", "host-name"])

    def test_scp_style(self):
        self.assertEqual([f.text for f in detect("scp a.txt x_test@host-name:/tmp/")], ["x_test", "host-name"])

    def test_dotted_host_is_email_not_split(self):
        self.assertEqual(kinds("ssh x_test@host-name.example.com"), [d.EMAIL])
        self.assertEqual(kinds("git@example.com:org/repo.git"), [d.EMAIL])

    def test_prompt_not_duplicated(self):
        self.assertEqual(kinds("x_test@host-name dir %"), [d.PROMPT_USER, d.PROMPT_HOST])

    def test_model_hostname_not_duplicated(self):
        fs = detect("ssh Taro@TaromanoMacBook-Air")
        self.assertEqual([(f.kind, f.text) for f in fs],
                         [(d.AT_USER, "Taro"), (d.AT_HOST, "TaromanoMacBook-Air")])

    def test_bare_at_not_detected(self):
        for text in ("@host-name", "x_test@", "a @ b", "@example"):
            self.assertEqual(kinds(text), [], text)

    def test_report(self):
        out = format_report(detect("ssh x_test@host-name"))
        self.assertIn("[user@host のユーザー名] 1行目 5-10列  x***", out)
        self.assertNotIn("x_test", out)


class Ipv6Test(unittest.TestCase):
    def test_forms(self):
        for text in ("2001:db8::1", "2001:0db8:0000:0000:0000:0000:0000:0001", "2001:DB8::",
                     "::1", "2001:db8::1%en0", "::ffff:192.0.2.1", "2001:db8:0:0:0:0:192.0.2.1"):
            fs = detect("addr " + text)
            self.assertEqual([(f.kind, f.text) for f in fs], [(d.IP6, text)], text)
            self.assertEqual((fs[0].start, fs[0].end), (6, 5 + len(text)), text)

    def test_surrounding_punctuation(self):
        self.assertEqual([f.text for f in detect("at 2001:db8::1.")], ["2001:db8::1"])
        self.assertEqual([f.text for f in detect("at 2001:db8::1, ok")], ["2001:db8::1"])
        self.assertEqual([f.text for f in detect("[2001:db8::1]:8080")], ["2001:db8::1"])

    def test_ipv4_inside_ipv6_not_duplicated(self):
        self.assertEqual(kinds("::ffff:192.0.2.1"), [d.IP6])

    def test_non_ipv6_not_detected(self):
        for text in ("12:30:45", "12:30", "00:00:5E:00:53:01", "std::string", "Foo::bar",
                     "2001:db8::1g", "2001:db8:::1", "1:2:3:4:5:6:7:8:9", "10:30:15.123"):
            self.assertNotIn(d.IP6, kinds(text), text)

    def test_ipv4_still_detected(self):
        self.assertEqual(kinds("192.0.2.10"), [d.IP])

    def test_mac_still_detected(self):
        self.assertEqual(kinds("00:00:5E:00:53:01"), [d.MAC])


class PositionTest(unittest.TestCase):
    def test_line_and_column(self):
        text = "first\r\nsecond line\nip=192.0.2.1 mac 00:00:5E:00:53:01\n"
        fs = detect(text)
        self.assertEqual([(f.kind, f.line, f.start, f.end) for f in fs],
                         [(d.IP, 3, 4, 12), (d.MAC, 3, 18, 34)])


class JudgeTest(unittest.TestCase):
    def test_ok(self):
        self.assertEqual(judge("何も含まないテキスト\nhello world\n"), [])
        self.assertEqual(judge(""), [])

    def test_ng(self):
        self.assertTrue(judge("192.0.2.10"))

    def test_allow_list(self):
        self.assertEqual(judge("192.0.2.10", allow=["192.0.2.10"]), [])
        self.assertEqual(judge("192.0.2.10", allow=["192.0.2.11"]) != [], True)


class ReportTest(unittest.TestCase):
    def test_ok_report(self):
        self.assertEqual(format_report([]), "OK\n")

    def test_ng_report_masks_values(self):
        text = "a\nb\nip 192.0.2.10\nuser01@example.com\n"
        out = format_report(detect(text))
        self.assertTrue(out.startswith("NG\n"))
        self.assertIn("[IPアドレス]", out)
        self.assertIn("3行目 4-13列", out)
        self.assertIn("192.0.2.***", out)
        self.assertIn("u***@example.com", out)
        self.assertNotIn("192.0.2.10", out)
        self.assertNotIn("user01", out)

    def test_mask_path_and_others_hide_name(self):
        self.assertEqual(mask(d.USER_PATH, "/Users/user01"), "/Users/u***")
        self.assertEqual(mask(d.USER_PATH, r"C:\Users\user01"), "C:\\Users\\u***")
        self.assertNotIn("DUMMY1234567890", mask(d.SERIAL, "DUMMY1234567890"))
        self.assertNotIn("5E:00:53:01", mask(d.MAC, "00:00:5E:00:53:01"))

    def test_report_new_kinds(self):
        out = format_report(detect("x_test@host-name dir %\nip 2001:db8::1\n"))
        self.assertIn("[プロンプトのユーザー名] 1行目 1-6列  x***", out)
        self.assertIn("[プロンプトのホスト名] 1行目 8-16列  ho***", out)
        self.assertIn("[IPv6アドレス] 2行目 4-14列  2001:***", out)
        self.assertNotIn("x_test", out)
        self.assertNotIn("host-name", out)
        self.assertNotIn("db8", out)

    def test_low_confidence_marked(self):
        out = format_report(detect("DUMMY1234567890"))
        self.assertIn("確度:低", out)


if __name__ == "__main__":
    unittest.main()
