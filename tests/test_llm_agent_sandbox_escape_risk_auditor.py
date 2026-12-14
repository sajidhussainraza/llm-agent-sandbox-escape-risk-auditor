import copy
import json
import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
from llm_agent_sandbox_escape_risk_auditor import (  # noqa: E402
    AuditError, audit, main, render_csv, render_text)

EXAMPLES = pathlib.Path(__file__).resolve().parents[1] / "examples"


def load(name):
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.hardened = load("sample-hardened.json")

    def test_hardened_scores_100(self):
        report = audit(self.hardened)
        self.assertEqual(report["score"], 100.0)
        self.assertEqual(report["grade"], "A")
        self.assertEqual(report["verdict"], "HARDENED")
        self.assertEqual(report["findings"], [])

    def test_critical_scores_zero(self):
        report = audit(load("sample-critical.json"))
        self.assertEqual(report["score"], 0.0)
        self.assertEqual(report["verdict"], "CRITICAL")
        self.assertEqual(len(report["findings"]), 20)

    def test_porous_between(self):
        report = audit(load("sample-porous.json"))
        self.assertEqual(report["score"], 61.7)
        self.assertEqual(report["verdict"], "POROUS")
        self.assertEqual(len(report["findings"]), 11)

    def test_findings_sorted_by_points_lost(self):
        lost = [f["points_lost"] for f in audit(load("sample-critical.json"))["findings"]]
        self.assertEqual(lost, sorted(lost, reverse=True))

    def test_root_and_privileged_flagged_critical(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["process"]["run_as_root"] = True
        data["sandbox"]["process"]["privileged"] = True
        ids = {f["id"]: f["severity"] for f in audit(data)["findings"]}
        self.assertEqual(ids["non-root"], "critical")
        self.assertEqual(ids["not-privileged"], "critical")

    def test_dangerous_capability_named_in_fix(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["process"]["capabilities"] = ["sys_admin"]
        finding = audit(data)["findings"][0]
        self.assertEqual(finding["id"], "capabilities")
        self.assertIn("SYS_ADMIN", finding["fix"])

    def test_safe_capability_passes(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["process"]["capabilities"] = ["CHOWN"]
        self.assertEqual(audit(data)["score"], 100.0)

    def test_full_egress_loses_most_network_points(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["network_egress"] = "full"
        ids = {f["id"] for f in audit(data)["findings"]}
        self.assertIn("network-egress", ids)

    def test_dns_check_waived_when_no_egress(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["dns_filtering"] = False
        self.assertEqual(audit(data)["score"], 100.0)

    def test_long_timeout_partial_credit(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["resources"]["timeout_seconds"] = 7200
        finding = audit(data)["findings"][0]
        self.assertEqual((finding["id"], finding["points_lost"]), ("timeout", 2))

    def test_omitted_sections_count_as_absent(self):
        report = audit({"sandbox": {"runtime": "container",
                                     "network_egress": "allowlist"}})
        self.assertLess(report["score"], 50)
        self.assertGreater(len(report["findings"]), 10)

    def test_invalid_runtime_rejected(self):
        with self.assertRaises(AuditError):
            audit({"sandbox": {"runtime": "chroot", "network_egress": "none"}})

    def test_invalid_egress_rejected(self):
        with self.assertRaises(AuditError):
            audit({"sandbox": {"runtime": "wasm", "network_egress": "some"}})

    def test_missing_sandbox_rejected(self):
        with self.assertRaises(AuditError):
            audit({"organization": "x"})

    def test_non_bool_flag_rejected(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["process"]["seccomp"] = "yes"
        with self.assertRaises(AuditError):
            audit(data)

    def test_negative_limit_rejected(self):
        data = copy.deepcopy(self.hardened)
        data["sandbox"]["resources"]["memory_limit_mb"] = -1
        with self.assertRaises(AuditError):
            audit(data)

    def test_render_text_contains_verdict(self):
        self.assertIn("HARDENED", render_text(audit(self.hardened)))

    def test_render_csv_header_and_rows(self):
        rows = render_csv(audit(load("sample-porous.json"))).strip().splitlines()
        self.assertTrue(rows[0].startswith("organization,runtime"))
        self.assertEqual(len(rows), 12)

    def test_cli_fail_below_trips(self):
        path = str(EXAMPLES / "sample-critical.json")
        self.assertEqual(main([path, "--fail-below", "75"]), 1)

    def test_cli_success_exit_zero(self):
        path = str(EXAMPLES / "sample-hardened.json")
        self.assertEqual(main([path, "--fail-below", "75"]), 0)

    def test_cli_missing_file_exit_two(self):
        self.assertEqual(main(["does-not-exist.json"]), 2)


if __name__ == "__main__":
    unittest.main()
