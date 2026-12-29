import contextlib
import io
import json
import shutil
import tempfile
import unittest
from datetime import date
from pathlib import Path

from guardrail_ops import notify, redact, report
from guardrail_ops.cli import main
from guardrail_ops.controls import run
from guardrail_ops.load import load_dataset
from guardrail_ops.model import InputError

EXAMPLES = Path(__file__).parent.parent / "examples"
AS_OF = date(2026, 12, 29)


class Base(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.data = self.root / "data"
        shutil.copytree(EXAMPLES, self.data)

    def edit(self, name, old, new):
        path = self.data / name
        text = path.read_text(encoding="utf-8")
        self.assertIn(old, text)
        path.write_text(text.replace(old, new, 1), encoding="utf-8")

    def run_check(self, as_of=AS_OF, previous=None):
        return run(load_dataset(self.data), as_of, previous)

    def find(self, result, control, subject):
        return next((f for f in result["findings"]
                     if (f["control"], f["subject"]) == (control, subject)), None)

    def cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = main([str(a) for a in args])
        return code, out.getvalue(), err.getvalue()


class ControlTests(Base):
    def test_sample_findings_are_exactly_as_expected(self):
        got = {(f["control"], f["subject"], f["severity"], f["state"])
               for f in self.run_check()["findings"]}
        self.assertEqual(got, {
            ("ID-01", "idp/solgil@example.com", "critical", "open"),
            ("ID-01", "aws/noeul-cli", "critical", "open"),
            ("ID-02", "db/tmp_migration", "critical", "open"),
            ("ID-03", "aws/deploy-bot", "high", "open"),
            ("ID-04", "aws/bada-cli", "high", "open"),
            ("ID-04", "idp/nuri@example.com", "high", "open"),
            ("ID-04", "db/tmp_migration", "critical", "open"),
            ("ID-05", "db/tmp_migration", "high", "open"),
            ("ID-05", "vpn/nuri-vpn", "medium", "open"),
            ("ID-05", "idp/saebyeok@example.com", "medium", "excepted"),
            ("ID-06", "idp/iseul@example.com", "high", "open"),
            ("EP-01", "MAC-005", "high", "open"),
            ("EP-01", "WIN-008", "high", "open"),
            ("EP-02", "WIN-004", "high", "open"),
            ("EP-02", "WIN-006", "high", "open"),
            ("EP-03", "MAC-002", "medium", "excepted"),
            ("EP-03", "WIN-008", "medium", "open"),
            ("EP-04", "WIN-003", "high", "open"),
            ("AWS-01", "gd-0001", "critical", "open"),
            ("AWS-01", "insp-0002", "critical", "open"),
            ("AWS-01", "insp-0003", "high", "open"),
            ("EX-01", "EP-02:WIN-004", "medium", "open"),
        })

    def test_last_working_day_is_not_a_leaver(self):
        self.assertIsNone(self.find(self.run_check(date(2026, 12, 29)), "ID-01", "idp/byeol@example.com"))
        self.edit("people.csv", "active,2027-01-15", "active,2026-12-29")
        self.assertIsNone(self.find(self.run_check(), "ID-01", "idp/byeol@example.com"))
        self.assertIsNotNone(self.find(self.run_check(date(2026, 12, 30)), "ID-01", "idp/byeol@example.com"))

    def test_login_after_leaving_is_called_out(self):
        f = self.find(self.run_check(), "ID-01", "aws/noeul-cli")
        self.assertIn("퇴사 후 접속 기록 있음 (2026-12-20)", f["reasons"])

    def test_service_account_is_handed_over_not_suspended(self):
        f = self.find(self.run_check(), "ID-03", "aws/deploy-bot")
        self.assertIn("정지하지 않기", f["action"])

    def test_dormant_boundary(self):
        self.edit("accounts.csv", "true,2026-07-14", "true,2026-09-30")  # 정확히 90일
        self.assertIsNone(self.find(self.run_check(), "ID-05", "vpn/nuri-vpn"))
        self.edit("accounts.csv", "true,2026-09-30", "true,2026-09-29")
        self.assertIsNotNone(self.find(self.run_check(), "ID-05", "vpn/nuri-vpn"))

    def test_unknown_group_is_reported_not_ignored(self):
        self.assertTrue(any("bi-beta" in n for n in self.run_check()["notes"]))

    def test_track_new_resolved_and_first_seen(self):
        first = self.run_check()
        self.edit("accounts.csv", "active,admin,false,2026-12-20", "suspended,admin,false,2026-12-20")
        second = self.run_check(date(2027, 1, 10), first)
        self.assertIn("aws/noeul-cli", [f["subject"] for f in second["resolved"]])
        f = self.find(second, "ID-04", "aws/bada-cli")
        self.assertEqual((f["since"], f["new"], f["overdue"]), ("2026-12-29", False, True))
        self.assertTrue(self.find(second, "ID-01", "idp/solgil@example.com")["overdue"])


class ExceptionTests(Base):
    def assert_rejected(self, text):
        result = self.run_check()
        self.assertEqual(self.find(result, "EP-03", "MAC-002")["state"], "open")
        self.assertIn(text, self.find(result, "EX-01", "EP-03:MAC-002")["detail"])

    def test_too_long(self):
        self.edit("exceptions.toml", "expires_on = 2027-01-31", "expires_on = 2027-12-31")
        self.assert_rejected("최대 90일")

    def test_self_approval(self):
        self.edit("exceptions.toml", 'approved_by = "haneul@example.com"', 'approved_by = "bada@example.com"')
        self.assert_rejected("본인")

    def test_approver_left(self):
        self.edit("exceptions.toml", 'approved_by = "haneul@example.com"', 'approved_by = "noeul@example.com"')
        self.assert_rejected("승인자")

    def test_non_exemptible(self):
        self.edit("policy.toml", '["ID-01"]', '["ID-01", "EP-03"]')
        self.assert_rejected("허용하지 않는")

    def test_expires_after_last_day(self):
        self.assertEqual(self.find(self.run_check(date(2027, 1, 31)), "EP-03", "MAC-002")["state"], "excepted")
        self.assertEqual(self.find(self.run_check(date(2027, 2, 1)), "EP-03", "MAC-002")["state"], "open")

    def test_alternative_is_required(self):
        self.edit("exceptions.toml", 'alternative = "운영망', 'other = "운영망')
        with self.assertRaisesRegex(InputError, "alternative"):
            self.run_check()


class InputTests(Base):
    def test_bad_inputs_stop_the_check(self):
        cases = [
            ("accounts.csv", "active,user,false", "active,user,maybe", "accounts.csv:13"),
            ("accounts.csv", "last_login,groups", "last,groups", "last_login"),
            ("accounts.csv", "2026-12-27,", "2026-12-27", "열 개수"),
            ("accounts.csv", "2026-12-27", "2027-12-27", "미래"),
            ("devices.csv", "MAC-002", "MAC-001", "중복"),
            ("aws_findings.json", '"Findings"', '"NextToken": "x", "Findings"', "일부만"),
            ("aws_findings.json", '"Label": "MEDIUM"', '"Label": "ODD"', "심각도"),
            ("aws_findings.json", '"CreatedAt": "2026-12-20T03:12:00Z",', "", "ASFF"),
            ("policy.toml", "dormant_days = 90", 'dormant_days = "90"', "dormant_days"),
        ]
        for name, old, new, message in cases:
            with self.subTest(message):
                original = (self.data / name).read_bytes()
                self.edit(name, old, new)
                code, _, err = self.cli("check", "--data", self.data, "--as-of", AS_OF)
                self.assertEqual(code, 2)
                self.assertIn(message, err)
                (self.data / name).write_bytes(original)

    def test_column_mapping(self):
        self.edit("accounts.csv", "account_id", "userPrincipalName")
        self.edit("policy.toml", "# [columns.accounts]\n# account_id", "[columns.accounts]\naccount_id")
        self.assertEqual(len(self.run_check()["findings"]), 22)


class OutputTests(Base):
    def test_check_and_verify(self):
        out = self.root / "out"
        self.assertEqual(self.cli("check", "--data", self.data, "--as-of", AS_OF, "--out", out)[0], 1)
        self.assertEqual(self.cli("check", "--data", self.data, "--as-of", AS_OF, "--fail-on", "none")[0], 0)
        self.assertEqual(self.cli("verify", out, "--data", self.data)[0], 0)
        self.edit("people.csv", "김하늘", "김하나")
        code, text, _ = self.cli("verify", out, "--data", self.data)
        self.assertEqual((code, "people.csv" in text), (1, True))
        manifest = json.loads((out / "manifest.json").read_text(encoding="utf-8"))
        del manifest["outputs"]["report.md"]
        (out / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        self.assertEqual(self.cli("verify", out)[0], 2)

    def test_reports_escape_untrusted_text(self):
        self.edit("aws_findings.json", "API GetCallerIdentity", "<script>alert(1)</script> | x")
        result = self.run_check()
        self.assertNotIn("<script>alert", report.html(result))
        self.assertNotIn("<script>", report.markdown(result))
        self.assertIn(r"\| x", report.markdown(result))

    def test_redaction_round_trip(self):
        self.edit("aws_findings.json", "from an unusual location",
                  "from 203.0.113.7 by stranger@other.example on i-0123456789abcdef0")
        data = load_dataset(self.data)
        prompt, mapping = redact.build_prompt(run(data, AS_OF), data)
        secrets = [v for p in data.people for v in (p.name, p.email)]
        secrets += [a.account_id for a in data.accounts] + [d.device_id for d in data.devices]
        secrets += ["AKIAEXAMPLE", "111122223333", "203.0.113.7", "stranger", "i-0123456789abcdef0"]
        for value in secrets:
            self.assertNotIn(value.lower(), prompt.lower())
        token = next(t for t, v in mapping.items() if v == "박노을")
        self.assertEqual(redact.restore(f"{token} 확인", mapping), ("박노을 확인", []))
        self.assertEqual(redact.restore("[사람-999]", mapping)[1], ["[사람-999]"])

    def test_notification_has_no_identities(self):
        text = notify.build_message(self.run_check())["text"]
        self.assertIn("조치 필요 20건", text)
        for value in ("noeul", "박노을", "tmp_migration"):
            self.assertNotIn(value, text)
        with self.assertRaises(InputError):
            notify.send("http://example.com", {"text": "x"})


if __name__ == "__main__":
    unittest.main()
