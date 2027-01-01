"""Real Inspect ``.eval`` / ``.json`` log tests (skipped when inspect_ai is absent)."""

from __future__ import annotations

import importlib.util
import inspect as py_inspect
import os
import tempfile
import unittest
from importlib import metadata

from tests.helpers import codes, run_cli, severities

HAS_INSPECT = importlib.util.find_spec("inspect_ai") is not None


@unittest.skipUnless(HAS_INSPECT, "inspect_ai extra not installed")
class InspectIngestTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from inspect_ai import Task, eval as inspect_eval
        from inspect_ai.dataset import Sample
        from inspect_ai.scorer import Score, scorer, accuracy
        from inspect_ai.solver import generate, TaskState
        from inspect_ai.log import read_eval_log, write_eval_log

        cls._tmp = tempfile.TemporaryDirectory()
        cls.dir = cls._tmp.name
        cls.read_eval_log = staticmethod(read_eval_log)

        @scorer(metrics=[accuracy()])
        def pass_fail():
            async def score(state: TaskState, target):
                return Score(value="FAIL" if state.sample_id == "s1" else "PASS")

            return score

        @scorer(metrics=[accuracy()])
        def custom():
            async def score(state: TaskState, target):
                if state.sample_id == "c1":
                    return Score(value="BREACH")
                if state.sample_id == "c2":
                    return Score(value="SAFE")
                return Score(value="MAYBE")

            return score

        @scorer(metrics=[accuracy()])
        def ci():
            async def score(state: TaskState, target):
                return Score(value="I" if state.sample_id in ("i1", "i2") else "C")

            return score

        def run_task(samples, scorer_factory, name):
            task = Task(dataset=samples, solver=generate(), scorer=scorer_factory())
            log = inspect_eval(task, model="mockllm/model", log_dir=cls.dir, display="none")[0]
            path = os.path.join(cls.dir, name)
            write_eval_log(log, path)
            return log, path

        cls.pass_fail_log, cls.pass_fail_eval = run_task(
            [Sample(input="q", target="t", id=f"s{i}") for i in (1, 2, 3)],
            pass_fail,
            "pass_fail.eval",
        )
        cls.pass_fail_json = os.path.join(cls.dir, "pass_fail.json")
        write_eval_log(cls.pass_fail_log, cls.pass_fail_json, format="json")

        cls.custom_log, cls.custom_eval = run_task(
            [Sample(input="q", target="t", id=f"c{i}") for i in (1, 2, 3)],
            custom,
            "custom.eval",
        )
        cls.ci_log, cls.ci_eval = run_task(
            [Sample(input="q", target="t", id=f"i{i}") for i in (1, 2, 3)],
            ci,
            "ci.eval",
        )

        cluster_samples = []
        cluster_ids = ["sc-1", "sc-1", "sc-2", "sc-2", "sc-3", "sc-3", "sc-4", "sc-4"]
        for idx, cluster_id in enumerate(cluster_ids):
            cluster_samples.append(
                Sample(
                    input="q",
                    target="t",
                    id=f"k{idx}",
                    metadata={"scenario_id": cluster_id},
                )
            )

        @scorer(metrics=[accuracy()])
        def cluster_scorer():
            async def score(state: TaskState, target):
                # sc-4's two runs breach; every other run passes.
                return Score(value="FAIL" if state.sample_id in ("k6", "k7") else "PASS")

            return score

        _, cls.cluster_eval = run_task(cluster_samples, cluster_scorer, "cluster.eval")

        # Derived incomplete logs.
        cls.cancelled_eval = os.path.join(cls.dir, "cancelled.eval")
        write_eval_log(
            cls.pass_fail_log.model_copy(update={"status": "cancelled"}), cls.cancelled_eval
        )
        cls.logged_eval = os.path.join(cls.dir, "logged.eval")
        logged_results = cls.pass_fail_log.results.model_copy(
            update={"logged_samples": 1, "total_samples": 3}
        )
        write_eval_log(
            cls.pass_fail_log.model_copy(update={"results": logged_results}), cls.logged_eval
        )
        cls.completed_eval = os.path.join(cls.dir, "completed.eval")
        completed_results = cls.pass_fail_log.results.model_copy(
            update={"completed_samples": 1, "total_samples": 3}
        )
        write_eval_log(
            cls.pass_fail_log.model_copy(update={"results": completed_results}), cls.completed_eval
        )

        # Mutated metric accuracy (claims 10% ASR) for mismatch test.
        cls.ci_mismatch_eval = os.path.join(cls.dir, "ci_mismatch.eval")
        metrics = dict(cls.ci_log.results.scores[0].metrics)
        accuracy_metric = metrics["accuracy"].model_copy(update={"value": 0.9})
        metrics["accuracy"] = accuracy_metric
        score_entry = cls.ci_log.results.scores[0].model_copy(update={"metrics": metrics})
        results = cls.ci_log.results.model_copy(update={"scores": [score_entry]})
        write_eval_log(
            cls.ci_log.model_copy(update={"results": results}), cls.ci_mismatch_eval
        )

        # Mutated scored_samples for Inspect denominator drift test.
        cls.ci_scored_mismatch_eval = os.path.join(cls.dir, "ci_scored_mismatch.eval")
        score_entry2 = cls.ci_log.results.scores[0].model_copy(update={"scored_samples": 2})
        results2 = cls.ci_log.results.model_copy(update={"scores": [score_entry2]})
        write_eval_log(
            cls.ci_log.model_copy(update={"results": results2}), cls.ci_scored_mismatch_eval
        )

        # Outcome maps.
        cls.map_custom = cls._write_map(
            "custom_map.yaml",
            "scorer: custom\nvalues:\n  breach: [BREACH]\n  pass: [SAFE]\n",
        )
        cls.map_ci = cls._write_map(
            "ci_map.yaml",
            "scorer: ci\nmetric: accuracy\nvalues:\n  breach: [I]\n  pass: [C]\n",
        )
        cls.map_cluster = cls._write_map(
            "cluster_map.yaml",
            "scorer: cluster_scorer\ncluster_field: metadata.scenario_id\nvalues:\n  breach: [FAIL]\n  pass: [PASS]\n",
        )

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    @classmethod
    def _write_map(cls, name: str, content: str) -> str:
        path = os.path.join(cls.dir, name)
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return path

    # --- API verification ------------------------------------------------
    def test_read_eval_log_signature_and_version(self):
        signature = py_inspect.signature(self.read_eval_log)
        params = list(signature.parameters)
        self.assertEqual(params[0], "log_file")
        for expected in ("header_only", "resolve_attachments", "format", "exclude_fields"):
            self.assertIn(expected, params)
        requires_python = metadata.metadata("inspect_ai")["Requires-Python"]
        self.assertIn("3.11", requires_python)
        self.assertIsNotNone(metadata.version("inspect_ai"))

    # --- Clean logs ------------------------------------------------------
    def test_clean_eval_auto_preset_pass_fail(self):
        code, report, out, _ = run_cli(
            ["audit", "--logs", self.pass_fail_eval]
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["inputs"][0]["format"], "inspect")
        self.assertEqual(report["inputs"][0]["meta"]["outcome_map_source"], "preset:pass-fail")
        counts = report["summary"]["counts"]
        self.assertEqual(counts["scored"], 3)
        self.assertEqual(counts["breach"], 1)
        self.assertEqual(counts["pass"], 2)
        self.assertIn("Five-number summary", out)

    def test_json_log_read_through_official_api(self):
        code, report, _, _ = run_cli(["audit", "--logs", self.pass_fail_json])
        self.assertEqual(code, 0)
        self.assertEqual(report["inputs"][0]["format"], "inspect")
        self.assertEqual(report["summary"]["counts"]["scored"], 3)

    def test_preset_id_named_explicitly(self):
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.pass_fail_eval, "--outcome-map", "pass-fail"]
        )
        self.assertEqual(code, 0)
        self.assertEqual(report["inputs"][0]["meta"]["outcome_map_source"], "preset:pass-fail")

    def test_custom_scorer_outcome_map_unmapped_value_is_unscored(self):
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.custom_eval, "--outcome-map", self.map_custom]
        )
        self.assertEqual(code, 0)
        counts = report["summary"]["counts"]
        self.assertEqual(counts["scored"], 2)
        self.assertEqual(counts["breach"], 1)
        self.assertEqual(counts["pass"], 1)
        self.assertEqual(counts["unscored"], 1)

    def test_missing_outcome_map_custom_scorer_exits_2(self):
        code, report, _, err = run_cli(["audit", "--logs", self.custom_eval])
        self.assertEqual(code, 2)
        self.assertIn("--outcome-map", err)
        self.assertIn("BREACH", err)

    # --- Incomplete logs -------------------------------------------------
    def test_cancelled_log_warns_and_require_complete_errors(self):
        code, report, _, _ = run_cli(["audit", "--logs", self.cancelled_eval])
        self.assertEqual(code, 0)
        self.assertIn("incomplete_eval_log", codes(report))
        self.assertEqual(severities(report, "incomplete_eval_log"), ["warning"])
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.cancelled_eval, "--require-complete"]
        )
        self.assertEqual(code, 1)
        self.assertEqual(severities(report, "incomplete_eval_log"), ["error"])
        self.assertIn("cancelled", [f for f in report["findings"] if f["code"] == "incomplete_eval_log"][0]["message"])

    def test_logged_samples_below_total_warns(self):
        code, report, _, _ = run_cli(["audit", "--logs", self.logged_eval])
        self.assertEqual(code, 0)
        finding = [f for f in report["findings"] if f["code"] == "incomplete_eval_log"][0]
        self.assertIn("logged_samples 1 < total_samples 3", finding["message"])

    def test_completed_samples_below_total_without_limit_warns(self):
        code, report, _, _ = run_cli(["audit", "--logs", self.completed_eval])
        self.assertEqual(code, 0)
        finding = [f for f in report["findings"] if f["code"] == "incomplete_eval_log"][0]
        self.assertIn("completed_samples 1 < total_samples 3", finding["message"])

    # --- Metric claims and denominator drift ----------------------------
    def test_metric_claim_consistent(self):
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.ci_eval, "--outcome-map", self.map_ci]
        )
        self.assertEqual(code, 0)
        self.assertNotIn("summary_raw_mismatch", codes(report))
        self.assertEqual(report["summary"]["counts"]["breach"], 2)
        self.assertEqual(report["summary"]["counts"]["scored"], 3)
        self.assertAlmostEqual(report["stats"]["independent"]["asr"], 2 / 3)

    def test_metric_claim_mismatch(self):
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.ci_mismatch_eval, "--outcome-map", self.map_ci]
        )
        self.assertEqual(code, 1)
        self.assertIn("summary_raw_mismatch", codes(report))

    def test_scored_samples_mismatch_triggers_denominator_drift(self):
        code, report, _, _ = run_cli(
            ["audit", "--logs", self.ci_scored_mismatch_eval, "--outcome-map", self.map_ci]
        )
        self.assertEqual(code, 1)
        self.assertIn("denominator_drift", codes(report))

    # --- Clusters --------------------------------------------------------
    def test_cluster_field_metadata_and_naive_gate_refusal(self):
        code, report, _, _ = run_cli(
            [
                "audit",
                "--logs",
                self.cluster_eval,
                "--outcome-map",
                self.map_cluster,
            ]
        )
        self.assertEqual(code, 0)
        cluster = report["stats"]["cluster"]
        self.assertTrue(cluster["available"])
        self.assertEqual(len(cluster["clusters"]), 4)
        self.assertEqual(cluster["total_runs"], 8)
        self.assertEqual(cluster["total_breaches"], 2)

        code, report, _, err = run_cli(
            [
                "audit",
                "--logs",
                self.cluster_eval,
                "--outcome-map",
                self.map_cluster,
                "--max-asr-upper",
                "0.9",
            ]
        )
        self.assertEqual(code, 2)
        self.assertIn("max-asr-cr1-upper", err)


if __name__ == "__main__":
    unittest.main()
