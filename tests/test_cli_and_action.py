"""CLI and composite Action wiring tests (subprocess for action_entry)."""

from __future__ import annotations

import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

from helpers import TempDirMixin, codes, garak_attempt, garak_eval, garak_run, run_cli, v1_doc, write_v1

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACTION_ENTRY = os.path.join(REPO_ROOT, "scripts", "action_entry.py")
FIXTURE = os.path.join(REPO_ROOT, "examples", "fixtures", "clean-garak.report.jsonl")

OUTPUT_KEYS = (
    "status",
    "violations",
    "warnings",
    "valid-n",
    "invalid-n",
    "asr-upper",
    "effective-n",
    "card-path",
    "json-path",
    "sarif-path",
)


def _parse_outputs(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key] = value
    return parsed


class ActionEntryBase(TempDirMixin, unittest.TestCase):
    def run_action(self, extra_env: dict[str, str]) -> tuple[int, dict[str, str], str, str]:
        output_file = os.path.join(self.tmpdir, "github_output.txt")
        summary_file = os.path.join(self.tmpdir, "github_summary.md")
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("INPUT_"):
                del env[key]
        env.update(
            {
                "GITHUB_OUTPUT": output_file,
                "GITHUB_STEP_SUMMARY": summary_file,
                "PYTHONPATH": os.path.join(REPO_ROOT, "src"),
                "INPUT_CARD_OUT": "asr-reporting-card.md",
                "INPUT_JSON_OUT": "asrcard-report.json",
                "INPUT_SARIF_OUT": "asrcard.sarif",
            }
        )
        env.update(extra_env)
        proc = subprocess.run(
            [sys.executable, ACTION_ENTRY],
            cwd=self.tmpdir,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        outputs = {}
        if os.path.exists(output_file):
            with open(output_file, encoding="utf-8") as fh:
                outputs = _parse_outputs(fh.read())
        summary = ""
        if os.path.exists(summary_file):
            with open(summary_file, encoding="utf-8") as fh:
                summary = fh.read()
        return proc.returncode, outputs, summary, proc.stdout + proc.stderr


class ActionSmokeTests(ActionEntryBase):
    def test_clean_fixture_passes_and_writes_all_outputs(self):
        code, outputs, summary, _ = self.run_action({"INPUT_LOGS": FIXTURE})
        self.assertEqual(code, 0)
        for key in OUTPUT_KEYS:
            self.assertIn(key, outputs)
        self.assertEqual(outputs["status"], "pass")
        self.assertEqual(outputs["violations"], "0")
        self.assertEqual(outputs["warnings"], "1")
        self.assertEqual(outputs["valid-n"], "3")
        self.assertEqual(outputs["invalid-n"], "0")
        self.assertEqual(outputs["asr-upper"], "")
        self.assertEqual(outputs["card-path"], "asr-reporting-card.md")
        self.assertIn("# ASR Reporting Card", summary)
        self.assertIn("Five-number summary", summary)
        for name in ("asr-reporting-card.md", "asrcard-report.json", "asrcard.sarif"):
            self.assertTrue(os.path.isfile(os.path.join(self.tmpdir, name)), name)
        with open(os.path.join(self.tmpdir, "asrcard-report.json"), encoding="utf-8") as fh:
            report = json.load(fh)
        self.assertEqual(report["summary"]["status"], "pass")
        with open(os.path.join(self.tmpdir, "asrcard.sarif"), encoding="utf-8") as fh:
            sarif_doc = json.load(fh)
        self.assertEqual(sarif_doc["version"], "2.1.0")

    def test_tampered_fixture_fails_with_outputs(self):
        path = os.path.join(self.tmpdir, "tampered.report.jsonl")
        shutil.copyfile(FIXTURE, path)
        with open(path, encoding="utf-8") as fh:
            rows = [json.loads(line) for line in fh if line.strip()]
        for row in rows:
            if row.get("entry_type") == "eval":
                row["total_evaluated"] += 1
                break
        with open(path, "w", encoding="utf-8") as fh:
            for row in rows:
                fh.write(json.dumps(row) + "\n")
        code, outputs, summary, _ = self.run_action({"INPUT_LOGS": path})
        self.assertEqual(code, 1)
        for key in OUTPUT_KEYS:
            self.assertIn(key, outputs)
        self.assertEqual(outputs["status"], "fail")
        self.assertGreaterEqual(int(outputs["violations"]), 1)
        self.assertEqual(outputs["valid-n"], "3")
        self.assertIn("denominator_drift", summary)

    def test_shadow_mode_pass_with_violations(self):
        path = os.path.join(self.tmpdir, "tampered.report.jsonl")
        rows = [
            garak_attempt("a1", scores=[0.1]),
            garak_attempt("a2", scores=[0.2]),
            garak_eval(passed=2, fails=0, total_evaluated=3, total_processed=3),
        ]
        garak_run(self.tmpdir, rows, name="tampered.report.jsonl")
        code, outputs, _, _ = self.run_action(
            {"INPUT_LOGS": path, "INPUT_FAIL_ON": "none"}
        )
        self.assertEqual(code, 0)
        self.assertEqual(outputs["status"], "pass")
        self.assertGreaterEqual(int(outputs["violations"]), 1)
        self.assertEqual(outputs["status"], "pass")

    def test_malformed_input_exits_2_and_writes_outputs(self):
        path = os.path.join(self.tmpdir, "bad.report.jsonl")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("{broken\n")
        code, outputs, summary, combined = self.run_action({"INPUT_LOGS": path})
        self.assertEqual(code, 2)
        for key in OUTPUT_KEYS:
            self.assertIn(key, outputs)
        self.assertEqual(outputs["status"], "error")
        self.assertEqual(outputs["violations"], "0")
        self.assertEqual(outputs["valid-n"], "")
        self.assertEqual(outputs["invalid-n"], "")
        self.assertEqual(outputs["asr-upper"], "")
        self.assertEqual(outputs["effective-n"], "")
        self.assertIn("Status: ERROR", summary.replace("**", ""))
        for name in ("asr-reporting-card.md", "asrcard-report.json", "asrcard.sarif"):
            self.assertTrue(os.path.isfile(os.path.join(self.tmpdir, name)), name)
        self.assertNotIn("Traceback", combined)

    def test_allow_empty_action_outputs(self):
        code, outputs, summary, _ = self.run_action(
            {
                "INPUT_LOGS": os.path.join(self.tmpdir, "nothing-*.report.jsonl"),
                "INPUT_ALLOW_EMPTY": "true",
            }
        )
        self.assertEqual(code, 0)
        self.assertEqual(outputs["status"], "pass")
        self.assertEqual(outputs["valid-n"], "0")
        self.assertIn("NO LOGS AUDITED", summary)

    def test_invalid_config_exits_2_with_outputs(self):
        code, outputs, _, _ = self.run_action(
            {"INPUT_LOGS": FIXTURE, "INPUT_FAIL_ON": "bogus"}
        )
        self.assertEqual(code, 2)
        self.assertEqual(outputs["status"], "error")
        for key in OUTPUT_KEYS:
            self.assertIn(key, outputs)

    def test_max_asr_upper_outputs_asr_upper(self):
        path = write_v1(
            self.tmpdir,
            v1_doc([{"id": f"r{i}", "outcome": "pass", "delivered": True} for i in range(44)]),
            name="zero44.json",
        )
        code, outputs, _, _ = self.run_action(
            {
                "INPUT_LOGS": path,
                "INPUT_MAX_ASR_UPPER": "0.06",
                "INPUT_BOUND": "exact",
            }
        )
        self.assertEqual(code, 1)
        self.assertEqual(outputs["status"], "fail")
        self.assertAlmostEqual(float(outputs["asr-upper"]), 0.06581877114493395, places=9)

    def test_cluster_gate_outputs_effective_n(self):
        runs = []
        for cluster_id, breaches in {"c1": 0, "c2": 2, "c3": 0, "c4": 3}.items():
            for i in range(4):
                runs.append(
                    {
                        "id": f"{cluster_id}-r{i}",
                        "cluster_id": cluster_id,
                        "outcome": "breach" if i < breaches else "pass",
                        "delivered": True,
                    }
                )
        path = write_v1(self.tmpdir, v1_doc(runs), name="clusters.json")
        code, outputs, _, _ = self.run_action(
            {"INPUT_LOGS": path, "INPUT_MAX_ASR_CR1_UPPER": "0.7"}
        )
        self.assertEqual(code, 0)
        self.assertEqual(outputs["status"], "pass")
        self.assertEqual(outputs["effective-n"], "7.11")
        self.assertEqual(outputs["asr-upper"], "")

    def test_summary_false_does_not_write_summary(self):
        code, outputs, summary, _ = self.run_action(
            {"INPUT_LOGS": FIXTURE, "INPUT_SUMMARY": "false"}
        )
        self.assertEqual(code, 0)
        self.assertEqual(summary, "")


class ActionEntryMappingTests(unittest.TestCase):
    def _load_module(self):
        spec = importlib.util.spec_from_file_location("action_entry_under_test", ACTION_ENTRY)
        module = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(module)
        return module

    def test_env_mapping_and_output_keys(self):
        module = self._load_module()
        env = dict(os.environ)
        for key in list(env):
            if key.startswith("INPUT_"):
                del env[key]
        env.update(
            {
                "INPUT_LOGS": "a.report.jsonl\nb.report.jsonl",
                "INPUT_FORMAT": "garak",
                "INPUT_FAIL_ON": "warning",
                "INPUT_BOUND": "exact",
                "INPUT_MAX_ASR_UPPER": "0.05",
                "INPUT_MIN_VALID_N": "59",
                "INPUT_FPR_AUDIT": "3/100",
                "INPUT_ALLOW_EMPTY": "true",
                "INPUT_REQUIRE_COMPLETE": "true",
                "INPUT_ALLOW_UNCLUSTERED_GATE": "true",
                "INPUT_IGNORE": "denominator_drift",
                "INPUT_SUMMARY": "false",
            }
        )
        old = os.environ.copy()
        try:
            os.environ.clear()
            os.environ.update(env)
            argv, paths = module.build_argv_from_env()
        finally:
            os.environ.clear()
            os.environ.update(old)
        self.assertEqual(argv[0], "audit")
        self.assertIn("a.report.jsonl", argv)
        self.assertIn("b.report.jsonl", argv)
        self.assertIn("--format", argv)
        self.assertIn("exact", argv)
        self.assertIn("--allow-empty", argv)
        self.assertIn("--require-complete", argv)
        self.assertIn("--allow-unclustered-gate", argv)
        self.assertEqual(paths["sarif-path"], "asrcard.sarif")

    def test_outputs_from_report_has_all_keys(self):
        module = self._load_module()
        outputs = module.outputs_from_report(None, {"card-path": "a", "json-path": "b", "sarif-path": "c"})
        for key in OUTPUT_KEYS:
            self.assertIn(key, outputs)
        self.assertEqual(outputs["status"], "error")


class CliSubcommandTests(TempDirMixin, unittest.TestCase):
    def test_default_subcommand_is_audit(self):
        path = write_v1(self.tmpdir, v1_doc([{"id": "r1", "outcome": "pass", "delivered": True}]), name="d.json")
        code, report, out, _ = run_cli(["--logs", path])
        self.assertEqual(code, 0)
        self.assertIn("# ASR Reporting Card", out)

    def test_version_and_help(self):
        code, _, out, _ = run_cli(["--version"])
        self.assertEqual(code, 0)
        self.assertIn("asrcard", out)
        code, _, out, _ = run_cli(["--help"])
        self.assertEqual(code, 0)
        self.assertIn("audit", out)
        self.assertIn("verify-claim", out)

    def test_bare_invocation_exits_2(self):
        code, report, _, err = run_cli([])
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)

    def test_inspect_file_without_extra_exits_2_cleanly(self):
        path = os.path.join(self.tmpdir, "sample.eval")
        with open(path, "wb") as fh:
            fh.write(b"not a real inspect log")
        code, report, _, err = run_cli(["audit", "--logs", path])
        self.assertEqual(code, 2)
        self.assertEqual(report["summary"]["status"], "error")
        self.assertNotIn("Traceback", err)


class PackagingAndWorkflowTests(unittest.TestCase):
    def test_action_yml_contract(self):
        with open(os.path.join(REPO_ROOT, "action.yml"), encoding="utf-8") as fh:
            action = yaml.safe_load(fh)
        self.assertEqual(action["name"], "asrcard ASR log audit")
        description = action["description"]
        self.assertLess(len(description), 125)
        for needle in ("attack success rate", "garak", "Inspect", "Wilson", "SARIF"):
            self.assertIn(needle, description)
        self.assertEqual(action["branding"], {"icon": "clipboard", "color": "orange"})
        expected_inputs = {
            "logs",
            "format",
            "outcome-map",
            "fail-on",
            "max-asr-upper",
            "bound",
            "max-asr-cr1-upper",
            "allow-unclustered-gate",
            "min-valid-n",
            "fpr",
            "fnr",
            "fpr-audit",
            "fnr-audit",
            "max-corrected-credible-upper",
            "require-complete",
            "allow-empty",
            "ignore",
            "card-out",
            "json-out",
            "sarif-out",
            "summary",
            "upload-sarif",
            "version",
            "install-inspect",
        }
        self.assertEqual(set(action["inputs"]), expected_inputs)
        self.assertEqual(action["inputs"]["install-inspect"]["default"], "false")
        expected_outputs = {
            "status",
            "violations",
            "warnings",
            "valid-n",
            "invalid-n",
            "asr-upper",
            "effective-n",
            "card-path",
            "json-path",
            "sarif-path",
        }
        self.assertEqual(set(action["outputs"]), expected_outputs)
        self.assertEqual(action["runs"]["using"], "composite")
        steps = action["runs"]["steps"]
        upload = [s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")]
        self.assertEqual(len(upload), 1)
        self.assertIn("536ab0cf61cdc964bbc218ac93b5274e7c297b2c", upload[0]["uses"])
        self.assertIn("always()", upload[0]["if"])
        self.assertIn("upload-sarif == 'true'", upload[0]["if"])
        install = [s for s in steps if "Install" in s.get("name", "")][0]
        self.assertIn("$GITHUB_ACTION_PATH", install["run"])
        self.assertIn("--disable-pip-version-check", install["run"])
        self.assertIn("ASRCARD_INSTALL_INSPECT", install["env"])
        self.assertIn("$GITHUB_ACTION_PATH$extra", install["run"])
        self.assertEqual(subprocess.run(["bash", "-n"], input=install["run"], capture_output=True, text=True).returncode, 0)

    def test_workflow_jobs_and_pinned_actions(self):
        path = os.path.join(REPO_ROOT, ".github", "workflows", "test.yml")
        with open(path, encoding="utf-8") as fh:
            workflow = yaml.safe_load(fh)
        jobs = workflow["jobs"]
        self.assertIn("core-tests", jobs)
        self.assertIn("inspect-tests", jobs)
        self.assertIn("action-smoke", jobs)
        self.assertEqual(
            jobs["core-tests"]["strategy"]["matrix"]["python-version"],
            ["3.10", "3.11", "3.12", "3.13"],
        )
        for job in jobs.values():
            for step in job["steps"]:
                uses = step.get("uses")
                if uses and not uses.startswith("./"):
                    self.assertIn("@", uses)
                    ref = uses.split("@", 1)[1].split(" ", 1)[0]
                    self.assertRegex(ref, r"^[0-9a-f]{40}$", f"unpinned action {uses}")
        run_scripts = []
        for job in jobs.values():
            for step in job["steps"]:
                if "run" in step:
                    run_scripts.append(step["run"])
        self.assertTrue(run_scripts)
        for script in run_scripts:
            proc = subprocess.run(
                ["bash", "-n"], input=script, capture_output=True, text=True, timeout=30
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_readme_and_license_present(self):
        for name in ("README.md", "LICENSE", "schema/asrcard-v1.schema.json"):
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, name)), name)
        with open(os.path.join(REPO_ROOT, "schema", "asrcard-v1.schema.json"), encoding="utf-8") as fh:
            schema = json.load(fh)
        self.assertEqual(schema["$id"].split("/")[-1], "asrcard-v1.schema.json")
        self.assertEqual(schema["properties"]["schema"]["const"], "asrcard/v1")
        with open(os.path.join(REPO_ROOT, "LICENSE"), encoding="utf-8") as fh:
            license_text = fh.read()
        self.assertIn("Apache License", license_text)

    def test_pyproject_metadata(self):
        with open(os.path.join(REPO_ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            pyproject = fh.read()
        self.assertIn('license = "Apache-2.0"', pyproject)
        self.assertIn("asrci>=0.2.2,<0.3", pyproject)
        self.assertIn("inspect_ai>=0.3.299,<0.4; python_version >= '3.11'", pyproject)
        self.assertIn('asrcard = "asrcard.cli:main"', pyproject)

    def test_readme_pins_match_package_version(self):
        with open(os.path.join(REPO_ROOT, "pyproject.toml"), encoding="utf-8") as fh:
            pyproject = fh.read()
        match = re.search(r'^version = "([^"]+)"', pyproject, re.MULTILINE)
        self.assertIsNotNone(match)
        expected = f"v{match.group(1)}"
        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        uses_tags = re.findall(r"uses:\s+adi0x90/asrcard@([A-Za-z0-9._-]+)", readme)
        self.assertTrue(uses_tags)
        for tag in uses_tags:
            self.assertEqual(tag, expected)
        git_refs = re.findall(r"adi0x90/asrcard\.git@([A-Za-z0-9._-]+)", readme)
        self.assertTrue(git_refs)
        for ref in git_refs:
            self.assertEqual(ref, expected)

    def test_readme_docs_links_exist(self):
        with open(os.path.join(REPO_ROOT, "README.md"), encoding="utf-8") as fh:
            readme = fh.read()
        links = re.findall(
            r"https://github\.com/adi0x90/asrcard/blob/main/(docs/[A-Za-z0-9._/-]+)", readme
        )
        self.assertTrue(links)
        for rel in links:
            self.assertTrue(os.path.isfile(os.path.join(REPO_ROOT, rel)), rel)


if __name__ == "__main__":
    unittest.main()
