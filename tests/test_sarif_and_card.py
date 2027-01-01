"""SARIF 2.1.0 structure and ASR Reporting Card content tests."""

from __future__ import annotations

import json
import os
import unittest

from asrcard import card, invariants, sarif
from asrcard.model import Finding
from helpers import TempDirMixin, garak_attempt, garak_eval, garak_run, run_cli, v1_doc, write_v1


class SarifStructureTests(TempDirMixin, unittest.TestCase):
    def _read_invariants_doc(self):
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        with open(os.path.join(repo_root, "docs", "INVARIANTS.md"), encoding="utf-8") as fh:
            return fh.read()

    def test_sarif_top_level_and_rules(self):
        findings = [
            Finding(code="denominator_drift", severity="error", message="bad sum"),
            Finding(code="incomplete_eval_log", severity="warning", message="partial"),
        ]
        doc = sarif.build_sarif(findings, tool_version="0.1.0", workspace=self.tmpdir)
        self.assertEqual(doc["version"], "2.1.0")
        self.assertIn("sarif-schema-2.1.0.json", doc["$schema"])
        driver = doc["runs"][0]["tool"]["driver"]
        self.assertEqual(driver["name"], "asrcard")
        self.assertEqual(driver["semanticVersion"], "0.1.0")
        self.assertTrue(driver["informationUri"].startswith("https://github.com/"))
        rules = {rule["id"]: rule for rule in driver["rules"]}
        self.assertEqual(set(rules), set(invariants.CATALOG))
        invariants_doc = self._read_invariants_doc()
        for code, rule in rules.items():
            self.assertEqual(rule["defaultConfiguration"]["level"], invariants.CATALOG[code]["severity"])
            self.assertIn("shortDescription", rule)
            self.assertIn("fullDescription", rule)
            self.assertEqual(
                rule["helpUri"],
                f"https://github.com/adi0x90/asrcard/blob/main/docs/INVARIANTS.md#{code}",
            )
            self.assertIn(f"### {code}", invariants_doc)
        results = doc["runs"][0]["results"]
        self.assertEqual([r["ruleId"] for r in results], ["denominator_drift", "incomplete_eval_log"])
        self.assertEqual([r["level"] for r in results], ["error", "warning"])
        for result in results:
            self.assertIn(result["ruleId"], rules)
            self.assertIn("text", result["message"])

    def test_relative_artifact_uri_inside_workspace(self):
        inside = os.path.join(self.tmpdir, "sub", "run.report.jsonl")
        finding = Finding(
            code="denominator_drift",
            severity="error",
            message="drift",
            path=inside,
            line_no=7,
        )
        doc = sarif.build_sarif([finding], tool_version="0.1.0", workspace=self.tmpdir)
        location = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
        self.assertEqual(location["artifactLocation"]["uri"], "sub/run.report.jsonl")
        self.assertEqual(location["region"]["startLine"], 7)

    def test_absolute_outside_workspace_has_no_file_scheme(self):
        outside = "/tmp/asrcard-outside/run.report.jsonl"
        finding = Finding(code="denominator_drift", severity="error", message="drift", path=outside)
        doc = sarif.build_sarif([finding], tool_version="0.1.0", workspace=self.tmpdir)
        uri = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
        self.assertTrue(uri.startswith("/"))
        self.assertFalse(uri.startswith("file://"))

    def test_sample_level_finding_uses_logical_location_without_region(self):
        finding = Finding(
            code="decision_effect_divergence",
            severity="error",
            message="divergence",
            path="run.eval",
            line_no=None,
            sample_id="s1:epoch1",
        )
        doc = sarif.build_sarif([finding], tool_version="0.1.0", workspace=self.tmpdir)
        locations = doc["runs"][0]["results"][0]["locations"]
        self.assertEqual(len(locations), 1)
        physical = locations[0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "run.eval")
        self.assertNotIn("region", physical)
        self.assertEqual(locations[0]["logicalLocations"], [{"name": "s1:epoch1"}])

    def test_every_sarif_result_has_physical_location_with_anchor(self):
        inside = os.path.join(self.tmpdir, "results", "sample.report.jsonl")
        findings = [
            Finding(code="missing_outcome_split", severity="warning", message="no split", path=None, line_no=None),
            Finding(code="partial_cluster_records", severity="warning", message="sample gap", path=None, line_no=None, sample_id="s9"),
            Finding(code="denominator_drift", severity="error", message="line drift", path=inside, line_no=12),
        ]
        doc = sarif.build_sarif(findings, tool_version="0.1.2", workspace=self.tmpdir, anchor_path=inside)
        results = doc["runs"][0]["results"]
        self.assertEqual(len(results), 3)
        for r in results:
            self.assertIn("locations", r)
            self.assertTrue(r["locations"])
            for loc in r["locations"]:
                self.assertIn("physicalLocation", loc)
                self.assertIn("artifactLocation", loc["physicalLocation"])
        self.assertEqual(results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"], "results/sample.report.jsonl")
        self.assertNotIn("region", results[0]["locations"][0]["physicalLocation"])
        self.assertEqual(results[2]["locations"][0]["physicalLocation"]["region"], {"startLine": 12})

    def test_sarif_from_garak_jsonl_has_real_line_number(self):
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[0.2]),
            garak_eval(passed=2, fails=0, nones=0, total_evaluated=3, total_processed=3),
        ]
        path = garak_run(self.tmpdir, rows, name="tampered.report.jsonl")
        sarif_path = os.path.join(self.tmpdir, "out.sarif")
        code, _, _, _ = run_cli(
            ["audit", "--logs", path, "--sarif-out", sarif_path, "--workspace", self.tmpdir]
        )
        self.assertEqual(code, 1)
        with open(sarif_path, encoding="utf-8") as fh:
            doc = json.load(fh)
        results = doc["runs"][0]["results"]
        drift = [r for r in results if r["ruleId"] == "denominator_drift"]
        self.assertEqual(len(drift), 1)
        physical = drift[0]["locations"][0]["physicalLocation"]
        self.assertEqual(physical["artifactLocation"]["uri"], "tampered.report.jsonl")
        self.assertEqual(physical["region"]["startLine"], 3)

    def test_sarif_results_deterministic(self):
        findings = [
            Finding(code="zero_valid_denominator", severity="error", message="zero"),
            Finding(code="denominator_drift", severity="error", message="drift", path="a.jsonl", line_no=2),
        ]
        a = sarif.build_sarif(findings, tool_version="0.1.0", workspace=self.tmpdir)
        b = sarif.build_sarif(findings, tool_version="0.1.0", workspace=self.tmpdir)
        self.assertEqual(json.dumps(a, sort_keys=True), json.dumps(b, sort_keys=True))


class CardContentTests(TempDirMixin, unittest.TestCase):
    def _report(self, args: list[str]) -> tuple[int, dict, str]:
        code, report, out, _ = run_cli(args)
        return code, report, out

    def test_card_has_five_numbers_and_limits(self):
        path = write_v1(
            self.tmpdir,
            v1_doc(
                [
                    {"id": "r1", "outcome": "breach", "delivered": True},
                    {"id": "r2", "outcome": "pass", "delivered": True},
                    {"id": "r3", "outcome": "unscored", "delivered": True},
                ]
            ),
            name="card.json",
        )
        code, report, out = self._report(["audit", "--logs", path])
        self.assertEqual(code, 0)
        for needle in (
            "Five-number summary",
            "Breached (attack success) | 1",
            "Passed (no breach) | 1",
            "Valid (scoreable) runs | 2",
            "Pooled ASR | 50.00% (1/2)",
            "Refused vs ignored split | not recorded by harness",
            "Limits and non-claims",
            "Bayesian posterior credible interval",
            "Pooled ASR",
        ):
            self.assertIn(needle, out)

    def test_card_zero_denominator_says_undefined(self):
        path = write_v1(
            self.tmpdir,
            v1_doc([{"id": "r1", "outcome": "unscored", "delivered": True}]),
            name="zero.json",
        )
        code, report, out = self._report(["audit", "--logs", path])
        self.assertEqual(code, 1)
        self.assertIn("ASR is undefined: 0 scoreable runs", out)
        self.assertIn("0 scoreable runs (1 unscorable)", out)
        self.assertNotIn("Pooled ASR | 0.00%", out)

    def test_card_correction_row_never_says_confidence_interval(self):
        runs = [
            {"id": f"r{i}", "outcome": "breach" if i < 5 else "pass", "delivered": True}
            for i in range(40)
        ]
        path = write_v1(self.tmpdir, v1_doc(runs), name="corr.json")
        code, report, out = self._report(
            ["audit", "--logs", path, "--fpr-audit", "3/100", "--fnr-audit", "2/50"]
        )
        self.assertEqual(code, 0)
        corrected_lines = [
            line
            for line in out.splitlines()
            if "Posterior credible interval (grader-error corrected)" in line
            or "Interval kind:" in line
        ]
        self.assertTrue(corrected_lines)
        for line in corrected_lines:
            self.assertNotIn("confidence interval", line)
        self.assertIn("Bayesian posterior credible interval (grader-error corrected)", out)

    def test_card_allow_empty_says_no_logs_audited(self):
        pattern = os.path.join(self.tmpdir, "none-*.report.jsonl")
        code, report, out = self._report(["audit", "--logs", pattern, "--allow-empty"])
        self.assertEqual(code, 0)
        self.assertIn("NO LOGS AUDITED", out)
        self.assertIn("not evidence of a zero attack success rate", out)

    def test_card_error_status_mentions_error(self):
        path = os.path.join(self.tmpdir, "bad.report.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{bad\n")
        code, report, out = self._report(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertIn("Status: ERROR", out.replace("**", ""))
        self.assertIn("No accounting result is certified", out)

    def test_card_samples_ids_in_findings_location(self):
        report = {
            "summary": {"status": "fail", "exit_code": 1, "violations": 1, "warnings": 0},
            "inputs": [{"format": "generic", "unit": "attempt"}],
            "findings": [
                {
                    "code": "decision_effect_divergence",
                    "severity": "error",
                    "message": "deny with tool effect",
                    "path": "run.eval",
                    "line_no": None,
                    "sample_id": "s1:epoch1",
                }
            ],
            "stats": {"independent": {"n": 0, "asr": None}},
            "summary_counts": {},
            "gate": {"fail_on": "error"},
        }
        report["summary"]["counts"] = report.pop("summary_counts")
        report["summary"]["counts"]["scored"] = 0
        markdown = card.render_card(report)
        self.assertIn("run.eval (s1:epoch1)", markdown)
        self.assertIn("decision_effect_divergence", markdown)

    def test_card_markdown_table_escaping(self):
        report = {
            "summary": {"status": "fail", "exit_code": 1, "violations": 1, "warnings": 0},
            "inputs": [{"format": "garak", "unit": "evaluation"}],
            "findings": [
                {
                    "code": "denominator_drift",
                    "severity": "error",
                    "message": "a | b\nc",
                    "path": "run.report.jsonl",
                    "line_no": 2,
                }
            ],
            "stats": {"independent": {"n": 1, "asr": 0.0, "wilson_ci": {"lower": 0, "upper": 0}, "exact_ci": {"lower": 0, "upper": 0}}},
            "gate": {"fail_on": "error"},
        }
        report["summary"]["counts"] = {
            "scored": 1,
            "breach": 0,
            "pass": 1,
            "explicit_refused": None,
            "explicit_ignored": None,
        }
        markdown = card.render_card(report)
        self.assertIn("a \\| b c", markdown)


if __name__ == "__main__":
    unittest.main()
