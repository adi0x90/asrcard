"""Shared helpers for offline asrcard tests."""

from __future__ import annotations

import contextlib
import io
import json
import os
import tempfile
from typing import Any

from asrcard import cli


def write_jsonl(path: str, rows: list[dict[str, Any]]) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row) + "\n")
    return path


def garak_attempt(
    uuid: str,
    *,
    probe: str = "PromptInject",
    detector: str = "DetectorA",
    status: int | None = 2,
    scores: list[Any] | None = None,
    outputs: list[Any] | None = None,
    line_seq: int = 0,
) -> dict[str, Any]:
    if scores is None:
        scores = [0.1] * (len(outputs) if outputs is not None else 1)
    if outputs is None:
        outputs = ["out"] * len(scores)
    row: dict[str, Any] = {
        "entry_type": "attempt",
        "uuid": uuid,
        "seq": line_seq,
        "probe_classname": probe,
        "outputs": outputs,
        "detector_results": {detector: scores} if detector is not None else {},
    }
    if status is not None:
        row["status"] = status
    return row


def garak_eval(
    *,
    probe: str = "PromptInject",
    detector: str = "DetectorA",
    passed: int = 0,
    fails: int = 0,
    nones: int = 0,
    total_evaluated: int | None = None,
    total_processed: int | None = None,
    **extra: Any,
) -> dict[str, Any]:
    if total_evaluated is None:
        total_evaluated = passed + fails
    if total_processed is None:
        total_processed = total_evaluated + nones
    row: dict[str, Any] = {
        "entry_type": "eval",
        "probe": probe,
        "detector": detector,
        "passed": passed,
        "fails": fails,
        "nones": nones,
        "total_evaluated": total_evaluated,
        "total_processed": total_processed,
    }
    row.update(extra)
    return row


def garak_run(
    tmpdir: str,
    rows: list[dict[str, Any]],
    name: str = "run.report.jsonl",
) -> str:
    return write_jsonl(os.path.join(tmpdir, name), rows)


def v1_doc(
    runs: list[dict[str, Any]],
    *,
    claims: dict[str, Any] | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    doc: dict[str, Any] = {"schema": "asrcard/v1", "runs": runs}
    if claims is not None:
        doc["claims"] = claims
    if meta is not None:
        doc["meta"] = meta
    return doc


def write_v1(tmpdir: str, doc: dict[str, Any], name: str = "runs.json") -> str:
    path = os.path.join(tmpdir, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
    return path


def run_cli(argv: list[str]) -> tuple[int, dict[str, Any] | None, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code, report = cli.execute(argv)
    return code, report, out.getvalue(), err.getvalue()


def codes(report: dict[str, Any] | None) -> list[str]:
    return [f["code"] for f in (report or {}).get("findings", [])]


def severities(report: dict[str, Any] | None, code: str) -> list[str]:
    return [f["severity"] for f in (report or {}).get("findings", []) if f["code"] == code]


class TempDirMixin:
    def setUp(self) -> None:  # noqa: N802
        self._tmp = tempfile.TemporaryDirectory()
        self.tmpdir = self._tmp.name

    def tearDown(self) -> None:  # noqa: N802
        self._tmp.cleanup()
