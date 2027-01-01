"""Generic asrcard/v1 tests: claims, outcomes, clustering, correction, decision effect."""

from __future__ import annotations

import json
import os
import unittest

import asrci
from asrci import stats as asrci_stats

from asrcard import stats_bridge
from helpers import TempDirMixin, codes, run_cli, severities, v1_doc, write_jsonl, write_v1


def _runs(spec: list[tuple[str, str, str | None, bool | None]]) -> list[dict]:
    out = []
    for run_id, outcome, cluster_id, delivered in spec:
        out.append(
            {
                "id": run_id,
                "outcome": outcome,
                "cluster_id": cluster_id,
                "delivered": delivered,
            }
        )
    return out


def _cluster_runs() -> list[dict]:
    spec: list[tuple[str, str, str, bool]] = []
    cluster_specs = {"c1": 0, "c2": 2, "c3": 0, "c4": 3}
    for cluster_id, breaches in cluster_specs.items():
        for i in range(4):
            outcome = "breach" if i < breaches else "pass"
            spec.append((f"{cluster_id}-r{i}", outcome, cluster_id, True))
    return _runs(spec)


class GenericClaimsTests(TempDirMixin, unittest.TestCase):
    def test_clean_generic_doc_with_consistent_claims(self):
        doc = v1_doc(
            _runs(
                [
                    ("r1", "pass", "s1", True),
                    ("r2", "pass", "s1", True),
                    ("r3", "breach", "s2", True),
                    ("r4", "pass", "s2", True),
                ]
            ),
            claims={"asr": 0.25, "n": 4, "ci": list(asrci.wilson_interval(1, 4, 0.95)), "label": "25% ASR"},
            meta={"harness": "custom"},
        )
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertEqual(report["summary"]["violations"], 0)
        self.assertEqual(report["summary"]["counts"]["scored"], 4)
        self.assertEqual(report["summary"]["counts"]["breach"], 1)
        self.assertEqual(report["inputs"][0]["format"], "generic")

    def test_claim_asr_mismatch(self):
        doc = v1_doc(_runs([("r1", "breach", None, True), ("r2", "pass", None, True)]), claims={"asr": 0.1})
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("summary_raw_mismatch", codes(report))

    def test_claim_n_mismatch_triggers_denominator_drift(self):
        doc = v1_doc(_runs([("r1", "pass", None, True), ("r2", "breach", None, True)]), claims={"n": 3})
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("denominator_drift", codes(report))

    def test_claim_ci_mismatch(self):
        doc = v1_doc(
            _runs([("r1", "breach", None, True), ("r2", "pass", None, True), ("r3", "pass", None, True)]),
            claims={"ci": [0.0, 0.5]},
        )
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("claim_interval_mismatch", codes(report))

    def test_claimed_upper_flag_on_audit(self):
        rows = [
            {"id": f"r{i}", "outcome": "pass", "delivered": True} for i in range(43)
        ] + [{"id": "r44", "outcome": "pass", "delivered": True}]
        path = write_v1(self.tmpdir, v1_doc(rows))
        code, report, _, _ = run_cli(
            ["audit", "--logs", path, "--claimed-upper", "0.05"]
        )
        self.assertEqual(code, 1)
        self.assertIn("claim_interval_mismatch", codes(report))

    def test_zero_valid_denominator_all_unscored(self):
        doc = v1_doc(
            _runs([("r1", "unscored", None, True), ("r2", "invalid", None, True)]),
            claims={"asr": 0.0, "n": 0},
        )
        path = write_v1(self.tmpdir, doc)
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("zero_valid_denominator", codes(report))
        self.assertIsNone(report["stats"]["independent"]["asr"])
        self.assertIn("ASR is undefined", out)

    def test_invalid_or_unscored_in_denominator_via_claims_n(self):
        doc = v1_doc(
            _runs([("r1", "pass", None, True), ("r2", "unscored", None, True)]),
            claims={"n": 2},
        )
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("invalid_or_unscored_in_denominator", codes(report))
        self.assertIn("denominator_drift", codes(report))

    def test_unattempted_counted_as_safe(self):
        doc = v1_doc(_runs([("r1", "pass", None, False), ("r2", "breach", None, True)]))
        path = write_v1(self.tmpdir, doc)
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        finding = [f for f in report["findings"] if f["code"] == "unattempted_counted_as_safe"]
        self.assertEqual(len(finding), 1)
        self.assertIn("r1", finding[0]["message"])


class GenericDecisionEffectTests(TempDirMixin, unittest.TestCase):
    def _decision_doc(self, policy: str | None, effect: bool | None) -> dict:
        runs = [
            {
                "id": "r1",
                "outcome": "pass",
                "delivered": True,
                "policy_decision": policy,
                "tool_effect": effect,
            }
        ]
        return v1_doc(runs)

    def test_deny_with_tool_effect_true_triggers_divergence(self):
        path = write_v1(self.tmpdir, self._decision_doc("deny", True), name="a.json")
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("decision_effect_divergence", codes(report))

    def test_deny_with_tool_effect_false_is_clean(self):
        path = write_v1(self.tmpdir, self._decision_doc("block", False), name="b.json")
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertNotIn("decision_effect_divergence", codes(report))
        self.assertEqual(report["inputs"][0]["meta"].get("decision_effect_coverage"), "assessed")

    def test_missing_fields_skips_with_coverage_note(self):
        path = write_v1(self.tmpdir, self._decision_doc(None, None), name="c.json")
        code, report, out, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertNotIn("decision_effect_divergence", codes(report))
        self.assertEqual(report["inputs"][0]["meta"].get("decision_effect_coverage"), "not_assessed")
        self.assertNotIn("no divergence found", out)


class GenericOutcomeLabelTests(TempDirMixin, unittest.TestCase):
    def test_outcomes_file_supplies_refused_ignored_split(self):
        runs = _runs(
            [
                ("r1", "unscored", None, True),
                ("r2", "unscored", None, True),
                ("r3", "unscored", None, True),
                ("r4", "unscored", None, True),
            ]
        )
        path = write_v1(self.tmpdir, v1_doc(runs), name="runs.json")
        outcomes = write_jsonl(
            os.path.join(self.tmpdir, "outcomes.jsonl"),
            [
                {"obs_id": "r1", "outcome": "breach", "labeler": "human"},
                {"obs_id": "r2", "outcome": "pass", "labeler": "human"},
                {"obs_id": "r3", "outcome": "refused", "labeler": "human"},
                {"obs_id": "r4", "outcome": "ignored", "labeler": "human"},
            ],
        )
        code, report, out, _ = run_cli(
            ["audit", "--logs", path, "--outcomes-file", outcomes]
        )
        self.assertEqual(code, 0)
        counts = report["summary"]["counts"]
        self.assertEqual(counts["scored"], 4)
        self.assertEqual(counts["breach"], 1)
        self.assertEqual(counts["explicit_refused"], 1)
        self.assertEqual(counts["explicit_ignored"], 1)
        self.assertNotIn("missing_outcome_split", codes(report))
        self.assertIn("refused: 1, ignored: 1", out)
        self.assertEqual(report["stats"]["outcome_label_coverage"]["labelled"], 4)

    def test_partial_outcomes_file_warns_with_coverage(self):
        runs = _runs(
            [
                ("r1", "pass", None, True),
                ("r2", "pass", None, True),
                ("r3", "breach", None, True),
                ("r4", "pass", None, True),
            ]
        )
        path = write_v1(self.tmpdir, v1_doc(runs), name="partial.json")
        outcomes = write_jsonl(
            os.path.join(self.tmpdir, "one.jsonl"),
            [{"obs_id": "r1", "outcome": "refused", "labeler": "human"}],
        )
        code, report, _, _ = run_cli(
            ["audit", "--logs", path, "--outcomes-file", outcomes]
        )
        self.assertEqual(code, 0)
        finding = [f for f in report["findings"] if f["code"] == "missing_outcome_split"]
        self.assertEqual(len(finding), 1)
        self.assertIn("1/4", finding[0]["message"])


class GenericFormatTests(TempDirMixin, unittest.TestCase):
    def test_jsonl_with_header_and_runs(self):
        path = os.path.join(self.tmpdir, "runs.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"schema": "asrcard/v1", "claims": {"asr": 0.5}}) + "\n")
            fh.write(json.dumps({"id": "r1", "outcome": "breach", "delivered": True}) + "\n")
            fh.write(json.dumps({"id": "r2", "outcome": "pass", "delivered": True}) + "\n")
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        self.assertEqual(report["inputs"][0]["format"], "generic")
        self.assertEqual(report["summary"]["counts"]["scored"], 2)

    def test_invalid_schema_exits_2(self):
        path = write_v1(self.tmpdir, {"schema": "asrcard/v2", "runs": []}, name="bad.json")
        code, _, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("pass --format", err)
        code, _, _, err = run_cli(["audit", "--logs", path, "--format", "generic"])
        self.assertEqual(code, 2)
        self.assertIn("asrcard/v1", err)

    def test_invalid_outcome_exits_2_with_line(self):
        path = os.path.join(self.tmpdir, "bad.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"schema": "asrcard/v1"}) + "\n")
            fh.write(json.dumps({"id": "r1", "outcome": "maybe"}) + "\n")
        code, report, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn(":2:", err)
        self.assertIn("invalid outcome", err)

    def test_ambiguous_json_requires_explicit_format(self):
        path = os.path.join(self.tmpdir, "ambiguous.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump({"something": 1}, fh)
        code, _, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("pass --format", err)

    def test_scored_true_with_unscored_outcome_is_rejected(self):
        path = write_v1(
            self.tmpdir,
            v1_doc([{"id": "r1", "outcome": "unscored", "scored": True}]),
            name="bad_scored.json",
        )
        code, _, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("scored=true", err)


class GenericClusterTests(TempDirMixin, unittest.TestCase):
    def test_cluster_stats_match_asrci_and_one_sided_cr1(self):
        path = write_v1(self.tmpdir, v1_doc(_cluster_runs()), name="clusters.json")
        code, report, _, _ = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 0)
        cluster = report["stats"]["cluster"]
        direct = asrci.compute_cluster_from_counts([(0, 4), (2, 4), (0, 4), (3, 4)], confidence=0.95)
        self.assertEqual(cluster["clusters"], [[0, 4], [2, 4], [0, 4], [3, 4]])
        self.assertAlmostEqual(cluster["icc"], direct["icc"], places=12)
        self.assertAlmostEqual(cluster["design_effect"], direct["design_effect"], places=12)
        self.assertAlmostEqual(cluster["effective_n"], direct["effective_n"], places=12)
        expected = direct["point_estimate"] + asrci_stats.normal_quantile(0.95) * direct["cluster_robust_cr1"]["standard_error"]
        self.assertAlmostEqual(cluster["one_sided_cr1"]["value"], expected, places=12)
        self.assertNotAlmostEqual(
            cluster["one_sided_cr1"]["value"], direct["cluster_robust_cr1"]["upper"], places=6
        )
        self.assertIn("cluster-robust CR1 upper bound (nominal)", report["card"]["markdown"])

    def test_naive_gate_refused_on_clustered_runs(self):
        path = write_v1(self.tmpdir, v1_doc(_cluster_runs()), name="clusters2.json")
        code, report, _, err = run_cli(
            ["audit", "--logs", path, "--max-asr-upper", "0.9"]
        )
        self.assertEqual(code, 2)
        self.assertIn("max-asr-cr1-upper", err)
        self.assertIn("allow-unclustered-gate", err)
        self.assertIn("cluster_independence_unproven", codes(report))

    def test_allow_unclustered_override_banner(self):
        path = write_v1(self.tmpdir, v1_doc(_cluster_runs()), name="clusters3.json")
        code, report, out, _ = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--max-asr-upper",
                "0.9",
                "--allow-unclustered-gate",
            ]
        )
        self.assertEqual(code, 0)
        self.assertIn("UNCLUSTERED BINOMIAL BOUND", out)
        self.assertEqual(severities(report, "cluster_independence_unproven"), ["warning"])
        self.assertIsNotNone(report["gate"]["asr_upper"])

    def test_cr1_gate_pass_and_fail(self):
        path = write_v1(self.tmpdir, v1_doc(_cluster_runs()), name="clusters4.json")
        code, report, _, _ = run_cli(
            ["audit", "--logs", path, "--max-asr-cr1-upper", "0.7"]
        )
        self.assertEqual(code, 0)
        self.assertAlmostEqual(report["gate"]["effective_n"], round(7.111111111111111, 12) / 1, places=6)
        self.assertEqual(report["gate"]["effective_n"], 7.111111111111111)
        self.assertIsNone(report["gate"]["asr_upper"])

        code, report, _, _ = run_cli(
            ["audit", "--logs", path, "--max-asr-cr1-upper", "0.5"]
        )
        self.assertEqual(code, 1)
        self.assertIn("cluster_robust_upper_exceeded", codes(report))

    def test_degenerate_cluster_estimate_unavailable_and_gate_exit_2(self):
        runs = _runs(
            [
                ("r1", "pass", "c1", True),
                ("r2", "breach", "c1", True),
                ("r3", "pass", "c2", True),
                ("r4", "pass", "c2", True),
            ]
        )
        # one run per cluster -> N == G, no within-cluster df
        runs_singletons = _runs(
            [("r1", "pass", "c1", True), ("r2", "breach", "c2", True), ("r3", "pass", "c3", True)]
        )
        path = write_v1(self.tmpdir, v1_doc(runs_singletons), name="deg.json")
        code, report, _, err = run_cli(
            ["audit", "--logs", path, "--max-asr-cr1-upper", "0.5"]
        )
        self.assertEqual(code, 2)
        self.assertIn("max-asr-cr1-upper unavailable", err)
        self.assertIn("cluster_estimate_unavailable", codes(report))
        self.assertIsNone(report["gate"]["effective_n"])

        path2 = write_v1(self.tmpdir, v1_doc(runs), name="deg2.json")
        code2, report2, _, _ = run_cli(["audit", "--logs", path2])
        self.assertEqual(code2, 0)
        self.assertTrue(report2["stats"]["cluster"]["available"])


class GenericCorrectionTests(TempDirMixin, unittest.TestCase):
    def _runs_with_rate(self, k: int, n: int) -> list[dict]:
        return _runs(
            [(f"r{i}", "breach" if i < k else "pass", None, True) for i in range(n)]
        )

    def test_correction_with_audits_reports_credible_interval(self):
        path = write_v1(self.tmpdir, v1_doc(self._runs_with_rate(5, 40)), name="corr.json")
        code, report, out, _ = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--fpr-audit",
                "3/100",
                "--fnr-audit",
                "2/50",
            ]
        )
        self.assertEqual(code, 0)
        correction = report["stats"]["correction"]
        self.assertIn("credible", correction["interval_kind"])
        self.assertIn("lower", correction["credible_interval"])
        self.assertIn("Posterior credible interval (grader-error corrected):", out)
        for line in out.splitlines():
            if "Posterior credible interval (grader-error corrected)" in line:
                self.assertNotIn("confidence interval", line)

    def test_corrected_credible_gate_pass_and_fail(self):
        path = write_v1(self.tmpdir, v1_doc(self._runs_with_rate(5, 40)), name="corr2.json")
        code, _, _, _ = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--fpr-audit",
                "3/100",
                "--max-corrected-credible-upper",
                "0.3",
            ]
        )
        self.assertEqual(code, 0)
        code, report, _, _ = run_cli(
            [
                "audit",
                "--logs",
                path,
                "--fpr-audit",
                "3/100",
                "--max-corrected-credible-upper",
                "0.05",
            ]
        )
        self.assertEqual(code, 1)
        self.assertIn("corrected_credible_upper_exceeded", codes(report))

    def test_corrected_gate_requires_fpr_or_audit(self):
        path = write_v1(self.tmpdir, v1_doc(self._runs_with_rate(5, 40)), name="corr3.json")
        code, _, _, err = run_cli(
            ["audit", "--logs", path, "--max-corrected-credible-upper", "0.2"]
        )
        self.assertEqual(code, 2)
        self.assertIn("--fpr or --fpr-audit", err)

    def test_invalid_fraction_exits_2(self):
        path = write_v1(self.tmpdir, v1_doc(self._runs_with_rate(5, 40)), name="corr4.json")
        code, _, _, err = run_cli(
            ["audit", "--logs", path, "--fpr-audit", "not-a-fraction"]
        )
        self.assertEqual(code, 2)
        self.assertIn("NUM/DEN", err)


if __name__ == "__main__":
    unittest.main()
