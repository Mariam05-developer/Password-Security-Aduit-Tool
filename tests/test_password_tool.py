import contextlib
import csv
import io
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from password_tool import audit, cli, hashing, patterns
from password_tool.compromised import CompromisedList
from password_tool.strength import evaluate

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample_accounts.csv"
WORDS = CompromisedList.load()
STRONG = "Vq7#mL2x!pRz9wKd"


def kinds(password, **kwargs):
    return {m.kind for m in patterns.find_all(password, WORDS, **kwargs)}


class CompromisedTests(unittest.TestCase):
    def test_match_kinds(self):
        cases = {"password": "exact", "PassWord": "case",
                 "p@$$w0rd": "variant", "Dragon2024!": "variant"}
        for password, kind in cases.items():
            with self.subTest(password=password):
                self.assertEqual(WORDS.check(password).kind, kind)

    def test_unlisted(self):
        self.assertFalse(WORDS.check(STRONG).found)

    def test_custom_file_skips_comments_and_blanks(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "list.txt"
            path.write_text("# note\n\nzebra-crossing\n", encoding="utf-8")
            custom = CompromisedList.load(path)
        self.assertEqual(len(custom), 1)
        self.assertEqual(custom.check("zebra-crossing").rank, 1)


class PatternTests(unittest.TestCase):
    def test_detectors(self):
        cases = {
            "xxabcdexx": "sequence",
            "xx9876xx": "sequence",
            "zzasdfgzz": "keyboard",
            "kkkkkk": "repeat",
            "xk9xk9xk9": "repeat",
            "zz14/03/1992": "date",
            "zz1987zz": "year",
            "my-Dr4g0n-pw": "dictionary",
        }
        for password, kind in cases.items():
            with self.subTest(password=password):
                self.assertIn(kind, kinds(password))

    def test_personal_info(self):
        self.assertIn("personal", kinds(
            "xxJordanna!!", user_inputs=["jordanna@example.com"]))

    def test_random_password_is_clean(self):
        self.assertEqual(kinds(STRONG), set())

    def test_descriptions_do_not_leak_password(self):
        for match in patterns.find_all("sunshine1987qwerty", WORDS):
            self.assertNotIn("sunshine", match.description)
            self.assertNotIn("1987", match.description)


class StrengthTests(unittest.TestCase):
    def test_listed_password_scores_zero(self):
        self.assertEqual(evaluate("password", WORDS).score, 0)

    def test_disguised_password_is_weak(self):
        self.assertLessEqual(evaluate("P@ssw0rd2024!", WORDS).score, 1)

    def test_random_password_is_very_strong(self):
        self.assertEqual(evaluate(STRONG, WORDS).score, 4)

    def test_short_password_is_capped(self):
        self.assertLessEqual(evaluate("q#9Z!m", WORDS).score, 1)

    def test_patterns_lower_estimate(self):
        report = evaluate("abcdefgh12345678", WORDS)
        self.assertLess(report.estimated_bits, report.brute_force_bits / 2)

    def test_long_repetition_is_not_strong(self):
        self.assertLess(evaluate("1a@4" * 2000, WORDS).score, 3)

    def test_edge_inputs(self):
        for password in ["", "a", "éß漢" * 4, "a" * 5000, "\t\n\0"]:
            with self.subTest(length=len(password)):
                report = evaluate(password, WORDS)
                self.assertIn(report.score, range(5))
                self.assertTrue(report.crack_times)


class HashingTests(unittest.TestCase):
    def test_round_trip_and_unique_salts(self):
        for algorithm in hashing.ALGORITHMS:
            with self.subTest(algorithm=algorithm):
                first = hashing.hash_password("s3cret pass", algorithm)
                second = hashing.hash_password("s3cret pass", algorithm)
                self.assertNotEqual(first, second)
                self.assertNotIn("s3cret", first)
                self.assertTrue(hashing.verify_password("s3cret pass", first))
                self.assertFalse(hashing.verify_password("s3cret pasS", first))

    def test_rejects_bad_records(self):
        bad = [
            "", "plaintext", "md5$abc",
            "pbkdf2_sha256$999999999$c2FsdA==$aGFzaA==",
            "pbkdf2_sha256$1000$c2FsdA==$",
            "scrypt$1073741824$8$1$c2FsdA==$aGFzaA==",
            "scrypt$x$8$1$c2FsdA==$aGFzaA==",
        ]
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ValueError):
                hashing.verify_password("x", record)


class AuditTests(unittest.TestCase):
    def test_sample_audit(self):
        results = {r.username: r for r in
                   audit.audit(audit.read_accounts(SAMPLE), WORDS)}
        self.assertEqual(results["alice"].reuse_group, results["bob"].reuse_group)
        self.assertTrue(results["alice"].needs_action)
        self.assertFalse(results["dave"].needs_action)
        self.assertIn("personal", results["erin"].issues())

    def test_export_has_no_passwords_or_formulas(self):
        results = audit.audit([("=cmd", "hunter2secretvalue")], WORDS)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "out.csv"
            audit.write_csv(results, path)
            text = path.read_text(encoding="utf-8")
            with open(path, newline="", encoding="utf-8") as handle:
                row = list(csv.DictReader(handle))[0]
        self.assertNotIn("hunter2secretvalue", text)
        self.assertEqual(row["username"], "'=cmd")

    def test_missing_columns(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "bad.csv"
            path.write_text("name,pw\na,b\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                audit.read_accounts(path)


class CliTests(unittest.TestCase):
    def run_cli(self, argv, stdin=""):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch("sys.stdin", io.StringIO(stdin)), \
                contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_check_exit_codes_and_no_echo(self):
        code, out, _ = self.run_cli(["check", "--stdin"], "sunshine\n")
        self.assertEqual(code, 1)
        self.assertNotIn("sunshine", out)
        self.assertEqual(self.run_cli(["check", "--stdin"], STRONG + "\n")[0], 0)

    def test_empty_password_is_error(self):
        self.assertEqual(self.run_cli(["check", "--stdin"], "\n")[0], 2)

    def test_missing_wordlist_is_error(self):
        code, _, err = self.run_cli(["--wordlist", "nope.txt", "demo"])
        self.assertEqual(code, 2)
        self.assertIn("Error", err)

    def test_hash_then_verify(self):
        _, record, _ = self.run_cli(["hash", "--stdin"], "abc def\n")
        code = self.run_cli(["verify", record.strip(), "--stdin"], "abc def\n")[0]
        self.assertEqual(code, 0)

    def test_audit_refuses_to_overwrite_input(self):
        before = SAMPLE.read_bytes()
        code = self.run_cli(["audit", str(SAMPLE), "-o", str(SAMPLE)])[0]
        self.assertEqual(code, 2)
        self.assertEqual(SAMPLE.read_bytes(), before)


if __name__ == "__main__":
    unittest.main()
