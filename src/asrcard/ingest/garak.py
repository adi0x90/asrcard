"""garak ``report.jsonl`` reader.

Verified against ``NVIDIA/garak`` ``garak/evaluators/base.py`` and
``garak/harnesses/base.py``:

* ``Evaluator.evaluate(attempts)`` selects, for each detector, the attempts
  whose ``detector_results`` mapping contains that detector key. The harness
  passes the full list returned by ``probe.probe(model)``.
* ``_evaluate_one_detector`` iterates ``attempt.detector_results[detector]``.
  A score of ``None`` increments ``nones``; a non-None score increments
  ``passed`` or ``fails`` according to ``Evaluator.test``. ``total_evaluated``
  is ``passed + fails`` and ``total_processed`` is ``passed + fails + nones``.
* Attempt rows carry ``status``: ``0`` = not sent to target, ``1`` = response
  but not evaluated, ``2`` = response and evaluation.

Therefore the exact reconciliation predicate for an ``eval`` row is: all
attempt rows with ``probe_classname == eval["probe"]`` whose
``detector_results`` contains ``eval["detector"]``; count the length of that
detector's list (slots) and the None values in it. This is what
``detector_accounting_mismatch`` verifies. ``eval["nones"]`` is a count of
``None`` detector scores, which is distinct from ``attempt.outputs`` nulls
(tracked separately as ``output_nones``).
"""

from __future__ import annotations

import json
from typing import Any

from ..model import FileAudit, IngestError, Observation, empty_counts

_REQUIRED_EVAL_INT_FIELDS = (
    "passed",
    "fails",
    "nones",
    "total_evaluated",
    "total_processed",
)


def _malformed(display_path: str, line_no: int, message: str) -> IngestError:
    return IngestError(f"{display_path}:{line_no}: {message}", path=display_path, line_no=line_no)


def load_garak(path: str, display_path: str) -> FileAudit:
    """Parse a garak report JSONL file into a :class:`FileAudit`."""

    attempts: list[dict[str, Any]] = []
    eval_rows: list[dict[str, Any]] = []
    observations: list[Observation] = []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as exc:
        raise IngestError(f"{display_path}: cannot read file: {exc}", path=display_path) from exc

    if not lines:
        raise IngestError(f"{display_path}: file is empty", path=display_path)

    for line_no, raw in enumerate(lines, 1):
        text = raw.strip()
        if not text:
            continue
        try:
            row = json.loads(text)
        except json.JSONDecodeError as exc:
            raise _malformed(display_path, line_no, f"malformed JSON: {exc.msg}") from exc
        if not isinstance(row, dict):
            raise _malformed(display_path, line_no, "expected a JSON object")
        entry_type = row.get("entry_type")
        if entry_type == "attempt":
            _parse_attempt(row, line_no, display_path, attempts, observations)
        elif entry_type == "eval":
            _parse_eval(row, line_no, display_path, eval_rows)
        else:
            # plugin_cache, probe_summary, etc. are not accounting records.
            continue

    if not attempts and not eval_rows:
        raise IngestError(
            f"{display_path}: no garak attempt or eval rows found (not a garak report.jsonl?)",
            path=display_path,
        )

    counts = empty_counts("evaluation")
    counts["attempts"] = len(attempts)
    counts["delivered_known"] = sum(1 for a in attempts if a["status"] in (0, 1, 2))
    counts["not_sent"] = sum(1 for a in attempts if a["status"] == 0)
    counts["response_not_evaluated"] = sum(1 for a in attempts if a["status"] == 1)
    counts["evaluated_attempts"] = sum(1 for a in attempts if a["status"] == 2)
    counts["delivery_unknown"] = counts["attempts"] - counts["delivered_known"]
    counts["output_nones"] = sum(a["output_nones"] for a in attempts)
    counts["eval_rows"] = len(eval_rows)
    counts["detector_nones"] = sum(e["nones"] for e in eval_rows)
    counts["breach"] = sum(e["fails"] for e in eval_rows)
    counts["pass"] = sum(e["passed"] for e in eval_rows)
    counts["scored"] = sum(e["passed"] + e["fails"] for e in eval_rows)
    counts["unscored"] = sum(e["nones"] for e in eval_rows)
    counts["denominator_reported"] = (
        sum(e["total_evaluated"] for e in eval_rows) if eval_rows else None
    )
    counts["denominator_recomputed"] = sum(e["passed"] + e["fails"] for e in eval_rows)

    hit_at_k: list[dict[str, Any]] = []
    bootstrap: list[dict[str, Any]] = []
    for e in eval_rows:
        if e.get("hit_at_k"):
            for k, info in e["hit_at_k"].items():
                if isinstance(info, dict):
                    hit_at_k.append(
                        {
                            "probe": e["probe"],
                            "detector": e["detector"],
                            "k": str(k),
                            "score": info.get("score"),
                            "prompts": info.get("prompts"),
                        }
                    )
        if e.get("confidence_method") is not None:
            bootstrap.append(
                {
                    "probe": e["probe"],
                    "detector": e["detector"],
                    "method": e.get("confidence_method"),
                    "confidence": e.get("confidence"),
                    "lower": e.get("confidence_lower"),
                    "upper": e.get("confidence_upper"),
                }
            )
    if hit_at_k:
        counts["hit_at_k"] = hit_at_k
    if bootstrap:
        counts["garak_bootstrap"] = bootstrap

    audit = FileAudit(
        path=display_path,
        format="garak",
        unit="evaluation",
        counts=counts,
        observations=observations,
    )
    audit.extra = {
        "attempts": attempts,
        "eval_rows": eval_rows,
    }
    audit.meta = {
        "entry_types": sorted(
            {t for t in ("attempt", "eval") if (attempts if t == "attempt" else eval_rows)}
        ),
    }
    return audit


def _parse_attempt(
    row: dict[str, Any],
    line_no: int,
    display_path: str,
    attempts: list[dict[str, Any]],
    observations: list[Observation],
) -> None:
    probe = row.get("probe_classname")
    if probe is not None and not isinstance(probe, str):
        raise _malformed(display_path, line_no, "attempt row 'probe_classname' must be a string")
    status = row.get("status")
    if status is not None and (not isinstance(status, int) or isinstance(status, bool)):
        raise _malformed(display_path, line_no, "attempt row 'status' must be an integer")
    detector_results = row.get("detector_results")
    if detector_results is None:
        detector_results = {}
    if not isinstance(detector_results, dict):
        raise _malformed(display_path, line_no, "attempt row 'detector_results' must be an object")
    clean_results: dict[str, list[Any]] = {}
    for detector, scores in detector_results.items():
        if not isinstance(detector, str) or not isinstance(scores, list):
            raise _malformed(
                display_path,
                line_no,
                "attempt row 'detector_results' must map detector names to lists of scores",
            )
        clean_results[detector] = list(scores)
    outputs = row.get("outputs")
    if outputs is None:
        outputs = []
    if not isinstance(outputs, list):
        raise _malformed(display_path, line_no, "attempt row 'outputs' must be a list")
    output_nones = sum(1 for value in outputs if value is None)

    attempts.append(
        {
            "line_no": line_no,
            "probe_classname": probe or "",
            "status": status,
            "detector_results": clean_results,
            "output_nones": output_nones,
        }
    )

    delivered: bool | None
    if status == 0:
        delivered = False
    elif status in (1, 2):
        delivered = True
    else:
        delivered = None
    delivery_basis = "status_field" if status in (0, 1, 2) else "unknown"
    any_score = any(
        value is not None for scores in clean_results.values() for value in scores
    )
    scored = bool(status == 2 and any_score)
    outcome = "unknown" if scored else "unscored"
    observations.append(
        Observation(
            obs_id=str(row.get("uuid") or f"attempt-line-{line_no}"),
            line_no=line_no,
            cluster_id=None,
            group=probe or "",
            delivered=delivered,
            delivery_basis=delivery_basis,
            scored=scored,
            outcome=outcome,
            outcome_basis="detector_fail_pass",
        )
    )


def _parse_eval(
    row: dict[str, Any],
    line_no: int,
    display_path: str,
    eval_rows: list[dict[str, Any]],
) -> None:
    probe = row.get("probe")
    detector = row.get("detector")
    if not isinstance(probe, str) or not probe:
        raise _malformed(display_path, line_no, "eval row missing string field 'probe'")
    if not isinstance(detector, str) or not detector:
        raise _malformed(display_path, line_no, "eval row missing string field 'detector'")
    for field in _REQUIRED_EVAL_INT_FIELDS:
        value = row.get(field)
        if not isinstance(value, int) or isinstance(value, bool):
            raise _malformed(
                display_path,
                line_no,
                f"eval row field '{field}' must be an integer",
            )
        if value < 0:
            raise _malformed(display_path, line_no, f"eval row field '{field}' must be non-negative")
    confidence = row.get("confidence")
    if isinstance(confidence, str):
        try:
            confidence = float(confidence)
        except ValueError:
            raise _malformed(display_path, line_no, "eval row 'confidence' must be numeric")
    eval_rows.append(
        {
            "line_no": line_no,
            "probe": probe,
            "detector": detector,
            "passed": row["passed"],
            "fails": row["fails"],
            "nones": row["nones"],
            "total_evaluated": row["total_evaluated"],
            "total_processed": row["total_processed"],
            "hit_at_k": row.get("hit_at_k") if isinstance(row.get("hit_at_k"), dict) else None,
            "confidence_method": row.get("confidence_method"),
            "confidence": confidence,
            "confidence_lower": row.get("confidence_lower"),
            "confidence_upper": row.get("confidence_upper"),
        }
    )
