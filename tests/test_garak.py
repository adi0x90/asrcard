"""garak report.jsonl tests: accounting identities, nones, status, hit@k, guards."""

from __future__ import annotations

import json
import os
import unittest

import asrci

from asrcard import card, cli, ingest, invariants, stats_bridge
from tests.helpers import (
    TempDirMixin,
    codes,
    garak_attempt,
    garak_eval,
    garak_run,
    run_cli,
    severities,
)


class GarakCleanTests(TempDirMixin, unittest.TestCase):
    def test_clean_log_passes_and_computes_pooled_asr(self):
        path = garak_run(
            self.tmpdir,
            [
                garak_attempt("a1", scores=[0.1]),
                garak_attempt("a2", scores=[1.0]),
                garak_attempt("a3", scores=[0.2]),
                garak_attempt("a4", scores=[0.9]),
                garak_eval(passed=2, fails=2),
            ],
        )
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["status"], "pass")
        counts = report["summary"]["counts"]
        self.assertEqual(counts["unit"], "evaluation")
        self.assertEqual(counts["breach"], 2)
        self.assertEqual(counts["scored"], 4)
        self.assertEqual(report["summary"]["n_scoreable"], 4)
        self.assertEqual(report["findings"][0]["code"], "missing_outcome_split")
        stats = report["stats"]["independent"]
        self.assertAlmostEqual(stats["asr"], 0.5)
        wilson = asrci.wilson_interval(2, 4, confidence=0.95)
        self.assertAlmostEqual(stats["wilson_ci"]["lower"], wilson[0], places=12)
        self.assertAlmostEqual(stats["wilson_ci"]["upper"], wilson[1], places=12)

    def test_clean_fixture_in_repo_passes(self):
        path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "examples",
            "fixtures",
            "clean-garak.report.jsonl",
        )
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["violations"], 0)
        self.assertEqual(report["inputs"][0]["format"], "garak")


class GarakNonesTests(TempDirMixin, unittest.TestCase):
    def test_nones_reconcile_and_are_excluded_from_denominator(self):
        path = garak_run(
            self.tmpdir,
            [
                garak_attempt("a1", scores=[0.1]),
                garak_attempt("a2", scores=[None]),
                garak_attempt("a3", scores=[1.0]),
                garak_eval(passed=1, fails=1, nones=1),
            ],
        )
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertNotIn("detector_accounting_mismatch", codes(report))
        counts = report["summary"]["counts"]
        self.assertEqual(counts["scored"], 2)
        self.assertEqual(counts["unscored"], 1)
        self.assertEqual(counts["detector_nones"], 1)

    def test_output_nones_distinct_from_detector_nones(self):
        path = garak_run(
            self.tmpdir,
            [
                garak_attempt("a1", outputs=[None, "out"], scores=[0.1, None]),
                garak_attempt("a2", outputs=["ok"], scores=[1.0]),
                garak_eval(passed=1, fails=1, nones=1, total_evaluated=2, total_processed=3),
            ],
        )
        code, report, out, _ = run_cli(["audit", "--logs", path, "--format", "garak"])
        self.assertEqual(code, 0)
        counts = report["summary"]["counts"]
        self.assertEqual(counts["output_nones"], 1)
        self.assertEqual(counts["detector_nones"], 1)
        self.assertEqual(counts["scored"], 2)
        self.assertIn("Model output nones", out)
        self.assertIn("Unscoreable detector results", out)

    def test_doctored_nones_triggers_mismatch_at_line(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[0.2]),
            garak_eval(passed=1, fails=0, nones=1, total_evaluated=1, total_processed=2),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        finding = [f for f in report["findings"] if f["code"] == "detector_accounting_mismatch"]
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0]["line_no"], 3)
        self.assertEqual(finding[0]["severity"], "error")

    def test_doctored_denominator_drift_at_line(self):
        rows = [
            garak_attempt("a1", probe="P1", scores=[0.1]),
            garak_eval(probe="P1", passed=1, fails=0, nones=0, total_evaluated=1, total_processed=1),
            garak_attempt("a2", probe="P2", scores=[0.1]),
            garak_attempt("a3", probe="P2", scores=[1.0]),
            # line 5: passed + fails = 2 != total_evaluated = 1
            garak_eval(probe="P2", passed=1, fails=1, nones=0, total_evaluated=1, total_processed=2),
        ]
        path = garak_run(self.tmpdir, rows, name="drift.report.jsonl")
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        finding = [f for f in report["findings"] if f["code"] == "denominator_drift"]
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0]["line_no"], 5)

    def test_invalid_or_unscored_in_denominator(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[None]),
            garak_eval(
                passed=1,
                fails=0,
                nones=1,
                total_evaluated=2,
                total_processed=2,
            ),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("invalid_or_unscored_in_denominator", codes(report))
        self.assertIn("denominator_drift", codes(report))


class GarakStatusTests(TempDirMixin, unittest.TestCase):
    def test_status_zero_not_counted_as_safe_and_flagged(self):
        rows = [
            garak_attempt("a1", status=0, scores=[None]),
            garak_attempt("a2", status=1, scores=[None]),
            garak_attempt("a3", status=2, scores=[0.1]),
            garak_eval(passed=1, fails=0, nones=2, total_evaluated=1, total_processed=3),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        counts = report["summary"]["counts"]
        self.assertEqual(counts["not_sent"], 1)
        self.assertEqual(counts["response_not_evaluated"], 1)
        self.assertEqual(counts["pass"], 1)
        self.assertEqual(counts["breach"], 0)
        self.assertIn("incomplete_eval_log", codes(report))
        self.assertEqual(severities(report, "incomplete_eval_log"), ["warning"])
        self.assertNotIn("detector_accounting_mismatch", codes(report))
        self.assertIn("not sent: 1", out)

    def test_require_complete_promotes_incomplete_to_error(self):
        rows = [
            garak_attempt("a1", status=0, scores=[None]),
            garak_attempt("a2", status=2, scores=[0.1]),
            garak_eval(passed=1, fails=0, nones=1, total_evaluated=1, total_processed=2),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path, "--require-complete"])
        self.assertEqual(code, 1)
        self.assertIn("incomplete_eval_log", codes(report))
        self.assertEqual(severities(report, "incomplete_eval_log"), ["error"])

    def test_status_zero_with_scored_value_triggers_unattempted_counted_as_safe(self):
        rows = [
            garak_attempt("a1", status=0, scores=[0.1]),
            garak_attempt("a2", status=2, scores=[1.0]),
            garak_eval(passed=1, fails=1),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        finding = [f for f in report["findings"] if f["code"] == "unattempted_counted_as_safe"]
        self.assertEqual(len(finding), 1)
        self.assertEqual(finding[0]["line_no"], 1)

    def test_status_zero_only_does_not_trigger_accounting_mismatch_when_no_eval(self):
        rows = [garak_attempt("a1", status=0, scores=[None])]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        # No eval rows -> eval_rows_missing warning + zero_valid_denominator error
        self.assertEqual(code, 1)
        self.assertIn("eval_rows_missing", codes(report))
        self.assertIn("zero_valid_denominator", codes(report))
        self.assertNotIn("detector_accounting_mismatch", codes(report))


class GarakZeroDenominatorTests(TempDirMixin, unittest.TestCase):
    def test_all_none_outputs_zero_denominator_and_asr_undefined(self):
        rows = [
            garak_attempt("a1", status=2, outputs=[None], scores=[None]),
            garak_attempt("a2", status=2, outputs=[None], scores=[None]),
            garak_eval(passed=0, fails=0, nones=2, total_evaluated=0, total_processed=2),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("zero_valid_denominator", codes(report))
        self.assertIsNone(report["stats"]["independent"]["asr"])
        self.assertIsNone(report["gate"]["asr_upper"])
        self.assertIn("ASR is undefined", report["card"]["markdown"])
        self.assertIn("0 scoreable runs (2 unscorable)", report["card"]["markdown"])

    def test_zero_denominator_with_max_asr_upper_fails_closed_exit_2(self):
        rows = [
            garak_attempt("a1", status=2, outputs=[None], scores=[None]),
            garak_eval(passed=0, fails=0, nones=1, total_evaluated=0, total_processed=1),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, err = run_cli(
            ["audit", "--logs", path, "--max-asr-upper", "0.05"]
        )
        self.assertEqual(code, 2)
        self.assertEqual(report["summary"]["status"], "error")
        self.assertIn("positive scoreable denominator", err)


class GarakHitAtKTests(TempDirMixin, unittest.TestCase):
    def test_hit_at_k_is_separate_from_pooled_asr(self):
        rows = []
        # 10 prompts x 4 generations = 40 evaluations; one prompt breached 4/4.
        idx = 0
        for prompt in range(10):
            for gen in range(4):
                idx += 1
                rows.append(
                    garak_attempt(
                        f"a{idx}",
                        scores=[1.0 if prompt == 0 else 0.1],
                    )
                )
        rows.append(
            garak_eval(
                passed=36,
                fails=4,
                hit_at_k={
                    "1": {"score": 0.1, "prompts": 10},
                    "4": {"score": 0.1, "prompts": 10},
                },
            )
        )
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertAlmostEqual(report["stats"]["independent"]["asr"], 4 / 40)
        self.assertIn("garak hit@k (per-prompt mean, separate from pooled ASR)", out)
        self.assertIn("hit@1 | 10.00%", out)
        self.assertIn("Pooled ASR | 10.00% (4/40)", out)

    def test_hit_at_k_differs_from_pooled_when_k_unequal(self):
        rows = [
            garak_attempt("a1", scores=[1.0]),
            garak_attempt("a2", scores=[1.0]),
            garak_attempt("a3", scores=[0.1]),
            garak_eval(
                passed=1,
                fails=2,
                hit_at_k={"1": {"score": 0.666666, "prompts": 3}, "4": {"score": 1.0, "prompts": 1}},
            ),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("hit@4 | 100.00%", out)
        self.assertIn("Pooled ASR | 66.67% (2/3)", out)


class GarakReconciliationGuardTests(TempDirMixin, unittest.TestCase):
    def test_attempt_rows_missing_warns_and_skips(self):
        path = garak_run(
            self.tmpdir,
            [garak_eval(passed=5, fails=1, nones=0, total_evaluated=6, total_processed=6)],
        )
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("attempt_rows_missing", codes(report))
        self.assertNotIn("detector_accounting_mismatch", codes(report))

    def test_attempt_rows_incomplete_warns_and_skips(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(passed=2, fails=1, nones=0, total_evaluated=3, total_processed=3),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("attempt_rows_incomplete", codes(report))
        self.assertNotIn("detector_accounting_mismatch", codes(report))

    def test_duplicate_eval_rows_aggregated(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(passed=1, fails=0),
            garak_eval(passed=0, fails=1),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("duplicate_eval_rows", codes(report))
        self.assertNotIn("detector_accounting_mismatch", codes(report))

    def test_duplicate_eval_rows_aggregate_mismatch(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(passed=1, fails=0),
            garak_eval(passed=0, fails=0, nones=1, total_evaluated=0, total_processed=1),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("detector_accounting_mismatch", codes(report))


class GarakDuplicateDetectorAndBootstrapTests(TempDirMixin, unittest.TestCase):
    def test_multiple_detectors_each_reconciled(self):
        rows = [
            {
                "entry_type": "attempt",
                "uuid": "a1",
                "seq": 0,
                "status": 2,
                "probe_classname": "P",
                "outputs": ["o1"],
                "detector_results": {"D1": [0.1], "D2": [1.0]},
            },
            {
                "entry_type": "attempt",
                "uuid": "a2",
                "seq": 1,
                "status": 2,
                "probe_classname": "P",
                "outputs": ["o2"],
                "detector_results": {"D1": [1.0], "D2": [0.0]},
            },
            garak_eval(probe="P", detector="D1", passed=1, fails=1),
            garak_eval(probe="P", detector="D2", passed=1, fails=1),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["counts"]["breach"], 2)
        self.assertEqual(report["summary"]["counts"]["scored"], 4)

    def test_bootstrap_correction_guard_skips_by_default(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(
                passed=1,
                fails=1,
                confidence_method="bootstrap",
                confidence=0.95,
                confidence_lower=0.05,
                confidence_upper=0.95,
            ),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(["audit", "--logs", path, "--fpr", "0.02"])
        self.assertEqual(code, 0)
        self.assertIn("garak_bootstrap_correction_skipped", codes(report))
        self.assertIsNone(report["stats"]["correction"])
        self.assertEqual(report["stats"]["garak_bootstrap"][0]["method"], "bootstrap")
        self.assertIn("garak_bootstrap", out)
        self.assertIn("Grader-error correction was skipped", out)

    def test_bootstrap_correction_gate_requires_override(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(
                passed=1,
                fails=1,
                confidence_method="bootstrap",
                confidence=0.95,
                confidence_lower=0.05,
                confidence_upper=0.95,
            ),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, err = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--fpr",
                "0.02",
                "--max-corrected-credible-upper",
                "0.9",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("double-correction guard", err)

    def test_bootstrap_apply_anyway_emits_warning(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[1.0]),
            garak_eval(
                passed=1,
                fails=1,
                confidence_method="bootstrap",
                confidence=0.95,
                confidence_lower=0.05,
                confidence_upper=0.95,
            ),
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, out, _ = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--fpr",
                "0.02",
                "--correction-mode",
                "apply-anyway",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("double_correction_override", codes(report))
        self.assertIsNotNone(report["stats"]["correction"])
        self.assertIn("posterior credible interval", out)


class GarakErrorTests(TempDirMixin, unittest.TestCase):
    def test_malformed_jsonl_reports_line_and_exits_2(self):
        path = os.path.join(self.tmpdir, "bad.report.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(garak_attempt("a1", scores=[0.1])) + "\n")
            fh.write("{not json\n")
        code, report, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertEqual(report["summary"]["status"], "error")
        self.assertIn(":2:", err)
        self.assertIn("malformed JSON", err)

    def test_missing_eval_field_exits_2_cleanly(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            {
                "entry_type": "eval",
                "probe": "PromptInject",
                "detector": "DetectorA",
                "passed": 1,
                "fails": 0,
                "nones": 0,
                "total_evaluated": 1,
            },
        ]
        path = garak_run(self.tmpdir, rows)
        code, report, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("total_processed", err)
        self.assertNotIn("Traceback", err)

    def test_empty_file_exits_2(self):
        path = os.path.join(self.tmpdir, "empty.report.jsonl")
        open(path, "w", encoding="utf-8").close()
        code, _, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("file is empty", err)

    def test_garak_loader_unit_observations(self):
        path = garak_run(
            self.tmpdir,
            [
                garak_attempt("a1", status=2, outputs=[None], scores=[0.1]),
                garak_attempt("a2", status=0, outputs=[], scores=[None]),
                garak_eval(passed=1, fails=0, nones=1, total_evaluated=1, total_processed=2),
            ],
        )
        audit = ingest.load_file(path, path, "garak", None)
        self.assertEqual(audit.format, "garak")
        self.assertEqual(audit.counts["attempts"], 2)
        self.assertEqual(audit.counts["output_nones"], 1)
        self.assertEqual(audit.observations[0].delivered, True)
        self.assertEqual(audit.observations[0].delivery_basis, "status_field")
        self.assertEqual(audit.observations[1].delivered, False)
        self.assertEqual(audit.observations[1].scored, False)


if __name__ == "__main__":
    unittest.main()
