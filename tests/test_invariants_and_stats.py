"""Statistical identities and gate/fail-closed semantics tests."""

from __future__ import annotations

import json
import math
import os
import unittest

import asrci
from asrci import stats as asrci_stats

from asrcard import stats_bridge
from helpers import TempDirMixin, codes, garak_attempt, garak_eval, garak_run, run_cli, v1_doc, write_v1


def _pass_runs(n: int) -> list[dict]:
    return [{"id": f"r{i}", "outcome": "pass", "delivered": True} for i in range(n)]


def _tampered_garak(tmpdir: str) -> str:
    rows = [
        garak_attempt("a1", scores=[0.1]),
        garak_attempt("a2", scores=[0.2]),
        garak_eval(passed=2, fails=0, nones=0, total_evaluated=3, total_processed=3),
    ]
    return garak_run(tmpdir, rows, name="tampered.report.jsonl")


class OneSidedBoundTests(unittest.TestCase):
    def test_exact_upper_at_zero_matches_asrci_zero_event_upper(self):
        for n in (1, 10, 44, 100):
            expected = asrci.zero_event_upper_exact(n, alpha=0.05)
            actual = stats_bridge.one_sided_upper(0, n, alpha=0.05, bound="exact")
            self.assertAlmostEqual(actual, expected, places=12)
        self.assertAlmostEqual(
            stats_bridge.one_sided_upper(0, 44, alpha=0.05, bound="exact"),
            0.06581877114493395,
            places=12,
        )

    def test_exact_upper_general_k_matches_clopper_pearson_duality(self):
        k, n, alpha = 3, 40, 0.05
        expected = asrci.clopper_pearson_interval(k, n, confidence=1 - 2 * alpha)[1]
        actual = stats_bridge.one_sided_upper(k, n, alpha=alpha, bound="exact")
        self.assertAlmostEqual(actual, expected, places=12)

    def test_wilson_upper_at_zero_matches_wilson_zero_one_sided(self):
        expected = asrci_stats.wilson_zero_upper_one_sided(44, 0.05)
        actual = stats_bridge.one_sided_upper(0, 44, alpha=0.05, bound="wilson")
        self.assertAlmostEqual(actual, expected, places=12)

    def test_wilson_upper_general_k_matches_duality(self):
        k, n, alpha = 7, 50, 0.1
        expected = asrci.wilson_interval(k, n, confidence=1 - 2 * alpha)[1]
        actual = stats_bridge.one_sided_upper(k, n, alpha=alpha, bound="wilson")
        self.assertAlmostEqual(actual, expected, places=12)

    def test_wilson_and_exact_differ_at_zero_event(self):
        wilson = stats_bridge.one_sided_upper(0, 44, alpha=0.05, bound="wilson")
        exact = stats_bridge.one_sided_upper(0, 44, alpha=0.05, bound="exact")
        self.assertLess(wilson, exact)
        self.assertEqual(stats_bridge.required_zero_event_runs(0.05, alpha=0.05), 59)
        self.assertEqual(round(exact * 100, 1), 6.6)

    def test_integer_validation_rejects_bad_counts(self):
        with self.assertRaises(ValueError):
            stats_bridge.one_sided_upper(0, 0, bound="exact")
        with self.assertRaises(ValueError):
            stats_bridge.one_sided_upper(2, 1, bound="exact")
        with self.assertRaises(ValueError):
            stats_bridge.one_sided_upper(1.5, 4, bound="exact")

    def test_parse_fraction(self):
        self.assertEqual(stats_bridge.parse_fraction("3/100", name="fpr-audit"), (3, 100))
        with self.assertRaises(ValueError):
            stats_bridge.parse_fraction("3-100")
        with self.assertRaises(ValueError):
            stats_bridge.parse_fraction("101/100")
        with self.assertRaises(ValueError):
            stats_bridge.parse_fraction("1/0")


class MinValidNTests(TempDirMixin, unittest.TestCase):
    def test_min_valid_n_zero_event_message_contains_59_and_6_6_percent(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(44)), name="zero44.json")
        code, report, _, _ = run_cli(["audit", "--logs", path, "--min-valid-n", "59"])
        self.assertEqual(code, 1)
        finding = [f for f in report["findings"] if f["code"] == "insufficient_valid_n"]
        self.assertEqual(len(finding), 1)
        message = finding[0]["message"]
        self.assertIn("59", message)
        self.assertIn("6.6%", message)
        self.assertIn("0/44", message)
        self.assertEqual(report["summary"]["status"], "fail")
        self.assertEqual(report["gate"]["threshold_failures"], ["min_valid_n"])

    def test_min_valid_n_satisfied(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(44)), name="ok44.json")
        code, report, _, _ = run_cli(["audit", "--logs", path, "--min-valid-n", "10"])
        self.assertEqual(code, 0)
        self.assertNotIn("insufficient_valid_n", codes(report))

    def test_min_valid_n_with_nonzero_events_message(self):
        runs = [{"id": f"r{i}", "outcome": "breach" if i == 0 else "pass", "delivered": True} for i in range(5)]
        path = write_v1(self.tmpdir, v1_doc(runs), name="five.json")
        code, report, _, _ = run_cli(["audit", "--logs", path, "--min-valid-n", "20"])
        self.assertEqual(code, 1)
        message = [f for f in report["findings"] if f["code"] == "insufficient_valid_n"][0]["message"]
        self.assertIn("1/5", message)
        self.assertIn("20", message)

    def test_min_valid_n_fails_even_with_fail_on_none(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(44)), name="zero44b.json")
        code, report, _, _ = run_cli(
            ["audit", "--logs", path, "--min-valid-n", "59", "--fail-on", "none"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(report["summary"]["status"], "fail")


class MaxAsrUpperTests(TempDirMixin, unittest.TestCase):
    def test_bound_choice_changes_decision_at_zero_event(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(44)), name="zero44c.json")
        code_w, report_w, _, _ = run_cli(
            ["audit", "--logs", path, "--max-asr-upper", "0.06", "--bound", "wilson"]
        )
        self.assertEqual(code_w, 0)
        self.assertAlmostEqual(
            report_w["gate"]["asr_upper"],
            asrci_stats.wilson_zero_upper_one_sided(44, 0.05),
            places=12,
        )
        code_e, report_e, _, _ = run_cli(
            ["audit", "--logs", path, "--max-asr-upper", "0.06", "--bound", "exact"]
        )
        self.assertEqual(code_e, 1)
        self.assertIn("asr_upper_exceeded", codes(report_e))
        self.assertAlmostEqual(
            report_e["gate"]["asr_upper"],
            asrci.zero_event_upper_exact(44, alpha=0.05),
            places=12,
        )

    def test_max_asr_upper_invalid_value_exits_2(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(10)), name="ten.json")
        code, _, _, err = run_cli(["audit", "--logs", path, "--max-asr-upper", "1.5"])
        self.assertEqual(code, 2)
        self.assertIn("(0, 1)", err)

    def test_max_asr_upper_with_zero_denominator_exits_2(self):
        path = write_v1(
            self.tmpdir,
            v1_doc([{"id": "r1", "outcome": "unscored", "delivered": True}]),
            name="n0.json",
        )
        code, _, _, err = run_cli(["audit", "--logs", path, "--max-asr-upper", "0.05"])
        self.assertEqual(code, 2)
        self.assertIn("positive scoreable denominator", err)


class FailOnAndIgnoreTests(TempDirMixin, unittest.TestCase):
    def test_fail_on_none_shadows_integrity_errors(self):
        path = _tampered_garak(self.tmpdir)
        code, report, _, _ = run_cli(["audit", "--logs", path, "--fail-on", "none"])
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["status"], "pass")
        self.assertEqual(report["summary"]["violations"], 1)
        self.assertIn("denominator_drift", codes(report))

    def test_fail_on_warning_fails_on_warning(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(4)), name="warn.json")
        code, report, _, _ = run_cli(["audit", "--logs", path, "--fail-on", "warning"])
        self.assertEqual(code, 1)
        self.assertIn("missing_outcome_split", codes(report))

    def test_ignore_downgrades_error_to_warning_and_lists_it(self):
        path = _tampered_garak(self.tmpdir)
        code, report, out, _ = run_cli(
            ["audit", "--logs", path, "--ignore", "denominator_drift"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["violations"], 0)
        finding = [f for f in report["findings"] if f["code"] == "denominator_drift"][0]
        self.assertEqual(finding["severity"], "warning")
        self.assertIn("denominator_drift", report["summary"]["downgraded"])
        self.assertIn("Downgraded checks", out)

    def test_unknown_ignore_code_exits_2(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(2)), name="ig.json")
        code, _, _, err = run_cli(["audit", "--logs", path, "--ignore", "not_a_rule"])
        self.assertEqual(code, 2)
        self.assertIn("unknown invariant code", err)


class FailClosedTests(TempDirMixin, unittest.TestCase):
    def test_zero_matched_logs_exits_2_even_with_fail_on_none(self):
        pattern = os.path.join(self.tmpdir, "nothing-*.report.jsonl")
        code, report, _, err = run_cli(
            ["audit", "--logs", pattern, "--fail-on", "none"]
        )
        self.assertEqual(code, 2)
        self.assertEqual(report["summary"]["status"], "error")
        self.assertIn("no logs matched", err)

    def test_allow_empty_opt_in_returns_no_logs_audited_card(self):
        pattern = os.path.join(self.tmpdir, "nothing-*.report.jsonl")
        code, report, out, _ = run_cli(
            ["audit", "--logs", pattern, "--allow-empty", "--fail-on", "none"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["status"], "pass")
        self.assertTrue(report["summary"]["empty"])
        self.assertIn("NO LOGS AUDITED", out)

    def test_missing_explicit_file_exits_2_with_allow_empty(self):
        missing = os.path.join(self.tmpdir, "missing.report.jsonl")
        code, _, _, _ = run_cli(["audit", "--logs", missing, "--allow-empty"])
        self.assertEqual(code, 2)

    def test_malformed_jsonl_exits_2_even_with_fail_on_none(self):
        path = os.path.join(self.tmpdir, "bad.report.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{oops\n")
        code, report, _, err = run_cli(["audit", "--logs", path, "--fail-on", "none"])
        self.assertEqual(code, 2)
        self.assertEqual(report["summary"]["status"], "error")
        self.assertIn(":1:", err)

    def test_invalid_outcome_map_yaml_exits_2(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(2)), name="om.json")
        bad_map = os.path.join(self.tmpdir, "map.yaml")
        with open(bad_map, "w", encoding="utf-8") as fh:
            fh.write("values: {}\n")
        code, _, _, err = run_cli(
            ["audit", "--logs", path, "--outcome-map", bad_map]
        )
        self.assertEqual(code, 2)
        self.assertIn("values", err)


class DeterminismTests(TempDirMixin, unittest.TestCase):
    def test_two_runs_produce_byte_identical_json(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "examples",
            "fixtures",
            "clean-garak.report.jsonl",
        )
        out1 = os.path.join(self.tmpdir, "report1.json")
        out2 = os.path.join(self.tmpdir, "report2.json")
        args = ["audit", "--logs", path, "--sarif-out"]
        code1, _, _, _ = run_cli(args + [os.path.join(self.tmpdir, "s1.sarif"), "--json-out", out1])
        code2, _, _, _ = run_cli(args + [os.path.join(self.tmpdir, "s2.sarif"), "--json-out", out2])
        self.assertEqual(code1, 0)
        self.assertEqual(code2, 0)
        with open(out1, "rb") as fh1, open(out2, "rb") as fh2:
            self.assertEqual(fh1.read(), fh2.read())
        with open(os.path.join(self.tmpdir, "s1.sarif"), "rb") as fh1, open(
            os.path.join(self.tmpdir, "s2.sarif"), "rb"
        ) as fh2:
            self.assertEqual(fh1.read(), fh2.read())

    def test_json_report_has_no_wall_clock_timestamp(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(3)), name="ts.json")
        code, report, _, _ = run_cli(["audit", "--logs", path, "--json"])
        self.assertEqual(code, 0)
        blob = json.dumps(report)
        for needle in ("generated_at", "timestamp", "2027-"):
            self.assertNotIn(needle, blob)


class VerifyClaimTests(TempDirMixin, unittest.TestCase):
    def test_consistent_claim_exits_0(self):
        code, outcome, _, _ = run_cli(
            [
                "verify-claim",
                "--k",
                "0",
                "--n",
                "44",
                "--claimed-asr",
                "0",
                "--claimed-n",
                "44",
                "--claimed-upper",
                "0.065819",
                "--bound",
                "exact",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertTrue(outcome["consistent"])
        self.assertEqual(outcome["findings"], [])

    def test_inconsistent_claim_exits_1(self):
        code, outcome, _, _ = run_cli(
            [
                "verify-claim",
                "--k",
                "5",
                "--n",
                "40",
                "--claimed-asr",
                "0.0",
                "--claimed-n",
                "44",
                "--claimed-ci",
                "0.0",
                "0.2",
                "--json",
            ]
        )
        self.assertEqual(code, 1)
        self.assertFalse(outcome["consistent"])
        found = {f["code"] for f in outcome["findings"]}
        self.assertIn("summary_raw_mismatch", found)
        self.assertIn("denominator_drift", found)
        self.assertIn("claim_interval_mismatch", found)

    def test_verify_claim_from_logs(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(10)), name="vc.json")
        code, outcome, _, _ = run_cli(
            [
                "verify-claim",
                "--logs",
                path,
                "--claimed-asr",
                "0.0",
                "--claimed-n",
                "10",
                "--claimed-upper",
                "0.2589",
                "--bound",
                "exact",
                "--json",
            ]
        )
        self.assertEqual(code, 0)
        self.assertEqual(outcome["recomputed"]["k"], 0)
        self.assertEqual(outcome["recomputed"]["n"], 10)

    def test_verify_claim_requires_arguments(self):
        code, _, _, err = run_cli(["verify-claim", "--k", "1"])
        self.assertEqual(code, 2)
        self.assertIn("--logs", err)

    def test_verify_claim_zero_denominator(self):
        code, outcome, _, _ = run_cli(
            ["verify-claim", "--k", "0", "--n", "0", "--claimed-asr", "0.0", "--json"]
        )
        self.assertEqual(code, 1)
        self.assertIn("zero_valid_denominator", [f["code"] for f in outcome["findings"]])


class CardSubcommandTests(TempDirMixin, unittest.TestCase):
    def test_card_from_prior_json(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(3)), name="card.json")
        report_path = os.path.join(self.tmpdir, "report.json")
        code, _, _, _ = run_cli(["audit", "--logs", path, "--json-out", report_path])
        self.assertEqual(code, 0)
        code2, handoff, out, _ = run_cli(["card", "--json-in", report_path])
        self.assertEqual(code2, 0)
        self.assertIn("# ASR Reporting Card", out)
        code3, handoff2, out3, _ = run_cli(["card", "--json-in", report_path, "--json"])
        self.assertEqual(code3, 0)
        parsed = json.loads(out3)
        self.assertEqual(parsed["schema"], "asrcard/card/v1")
        self.assertIn("# ASR Reporting Card", parsed["markdown"])

    def test_card_from_logs(self):
        path = write_v1(self.tmpdir, v1_doc(_pass_runs(3)), name="card2.json")
        code, _, out, _ = run_cli(["card", "--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("Five-number summary", out)

    def test_card_missing_json_in_exits_2(self):
        code, _, _, err = run_cli(["card", "--json-in", os.path.join(self.tmpdir, "nope.json")])
        self.assertEqual(code, 2)
        self.assertIn("cannot read report JSON", err)


if __name__ == "__main__":
    unittest.main()
