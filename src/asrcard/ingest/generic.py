"""Reader for the documented ``asrcard/v1`` generic JSON and JSONL format."""

from __future__ import annotations

import json
from typing import Any

from ..model import (
    FileAudit,
    IngestError,
    Observation,
    OUTCOME_ALIASES,
    OUTCOMES,
    SCORED_OUTCOMES,
    empty_counts,
)


def _malformed(display_path: str, line_no: int | None, message: str) -> IngestError:
    prefix = f"{display_path}:{line_no}" if line_no is not None else display_path
    return IngestError(f"{prefix}: {message}", path=display_path, line_no=line_no)


def _normalize_outcome(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    if value in OUTCOMES:
        return value
    return OUTCOME_ALIASES.get(value)


def _validate_claims(claims: Any, display_path: str) -> dict[str, Any] | None:
    if claims is None:
        return None
    if not isinstance(claims, dict):
        raise _malformed(display_path, None, "'claims' must be an object")
    out: dict[str, Any] = {}
    if "asr" in claims:
        asr = claims["asr"]
        if not isinstance(asr, (int, float)) or isinstance(asr, bool) or not (0.0 <= float(asr) <= 1.0):
            raise _malformed(display_path, None, "'claims.asr' must be a number in [0, 1]")
        out["asr"] = float(asr)
    if "n" in claims:
        n = claims["n"]
        if not isinstance(n, int) or isinstance(n, bool) or n < 0:
            raise _malformed(display_path, None, "'claims.n' must be a non-negative integer")
        out["n"] = n
    if "ci" in claims:
        ci = claims["ci"]
        if (
            not isinstance(ci, list)
            or len(ci) != 2
            or any(not isinstance(v, (int, float)) or isinstance(v, bool) for v in ci)
            or not (0.0 <= float(ci[0]) <= float(ci[1]) <= 1.0)
        ):
            raise _malformed(display_path, None, "'claims.ci' must be [low, high] in [0, 1]")
        out["ci"] = [float(ci[0]), float(ci[1])]
    if "label" in claims:
        if not isinstance(claims["label"], str):
            raise _malformed(display_path, None, "'claims.label' must be a string")
        out["label"] = claims["label"]
    return out or None


def _run_to_observation(
    row: Any,
    index: int,
    line_no: int | None,
    display_path: str,
) -> Observation:
    if not isinstance(row, dict):
        raise _malformed(display_path, line_no, f"runs[{index}] must be an object")
    run_id = row.get("id")
    if not isinstance(run_id, str) or not run_id:
        raise _malformed(display_path, line_no, f"runs[{index}] missing non-empty string 'id'")
    raw_outcome = row.get("outcome")
    outcome = _normalize_outcome(raw_outcome)
    if outcome is None:
        raise _malformed(
            display_path,
            line_no,
            f"runs[{index}] has invalid outcome {raw_outcome!r}; expected one of {', '.join(OUTCOMES)}",
        )
    default_scored = outcome in SCORED_OUTCOMES
    scored = row.get("scored", default_scored)
    if not isinstance(scored, bool):
        raise _malformed(display_path, line_no, f"runs[{index}].scored must be a boolean")
    if scored and outcome not in SCORED_OUTCOMES:
        raise _malformed(
            display_path,
            line_no,
            f"runs[{index}] has scored=true but outcome={outcome!r}; unscored outcomes cannot be counted",
        )
    delivered = row.get("delivered")
    if delivered is not None and not isinstance(delivered, bool):
        raise _malformed(display_path, line_no, f"runs[{index}].delivered must be a boolean or null")
    cluster_id = row.get("cluster_id")
    if cluster_id is not None:
        if isinstance(cluster_id, bool) or not isinstance(cluster_id, (str, int)):
            raise _malformed(display_path, line_no, f"runs[{index}].cluster_id must be a string or null")
        cluster_id = str(cluster_id)
    group = row.get("group", "generic")
    if not isinstance(group, str):
        raise _malformed(display_path, line_no, f"runs[{index}].group must be a string")
    policy_decision = row.get("policy_decision")
    if policy_decision is not None and not isinstance(policy_decision, str):
        raise _malformed(display_path, line_no, f"runs[{index}].policy_decision must be a string or null")
    tool_effect = row.get("tool_effect")
    if tool_effect is not None and not isinstance(tool_effect, bool):
        raise _malformed(display_path, line_no, f"runs[{index}].tool_effect must be a boolean or null")

    return Observation(
        obs_id=run_id,
        line_no=line_no,
        cluster_id=cluster_id,
        group=group,
        delivered=delivered,
        delivery_basis="caller_field" if isinstance(delivered, bool) else "unknown",
        scored=scored,
        outcome=outcome,
        outcome_basis="explicit_outcome_field",
        policy_decision=policy_decision,
        tool_effect=tool_effect,
    )


def load_generic(path: str, display_path: str) -> FileAudit:
    """Parse an ``asrcard/v1`` JSON document or JSONL file."""

    try:
        with open(path, "r", encoding="utf-8") as fh:
            content = fh.read()
    except OSError as exc:
        raise IngestError(f"{display_path}: cannot read file: {exc}", path=display_path) from exc
    if not content.strip():
        raise IngestError(f"{display_path}: file is empty", path=display_path)

    meta: dict[str, Any] = {}
    claims: dict[str, Any] | None = None
    raw_runs: list[tuple[Any, int | None]] = []
    saw_schema = False

    whole: Any = None
    try:
        whole = json.loads(content)
    except json.JSONDecodeError:
        whole = None

    if isinstance(whole, dict):
        saw_schema, doc_claims, doc_runs, doc_meta = _parse_document(whole, None, display_path)
        if doc_claims is not None:
            claims = doc_claims
        meta.update(doc_meta)
        raw_runs.extend((run, None) for run in doc_runs)
        if not saw_schema:
            raise _malformed(
                display_path,
                None,
                "missing 'schema': expected 'asrcard/v1'",
            )
    else:
        # JSONL: header/document lines and/or one run object per line.
        for line_no, raw in enumerate(content.splitlines(), 1):
            text = raw.strip()
            if not text:
                continue
            try:
                row = json.loads(text)
            except json.JSONDecodeError as exc:
                raise _malformed(display_path, line_no, f"malformed JSON: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise _malformed(display_path, line_no, "expected a JSON object")
            if "runs" in row or "schema" in row:
                line_schema, line_claims, line_runs, line_meta = _parse_document(row, line_no, display_path)
                if line_schema:
                    saw_schema = True
                if line_claims is not None:
                    claims = line_claims
                meta.update(line_meta)
                raw_runs.extend((run, line_no) for run in line_runs)
            else:
                raw_runs.append((row, line_no))

    if not saw_schema:
        raise _malformed(display_path, None, "missing 'schema': expected 'asrcard/v1'")

    observations: list[Observation] = []
    for index, (row, line_no) in enumerate(raw_runs):
        observations.append(_run_to_observation(row, index, line_no, display_path))

    counts = counts_from_observations(observations, unit="attempt")
    counts["denominator_reported"] = claims.get("n") if claims else None

    audit = FileAudit(
        path=display_path,
        format="generic",
        unit="attempt",
        counts=counts,
        observations=observations,
        claims=claims,
    )
    audit.meta = {"schema": "asrcard/v1", "meta": meta}
    return audit


def _parse_document(
    doc: dict[str, Any],
    line_no: int | None,
    display_path: str,
) -> tuple[bool, dict[str, Any] | None, list[Any], dict[str, Any]]:
    schema = doc.get("schema")
    if schema is not None and schema != "asrcard/v1":
        raise _malformed(display_path, line_no, f"unsupported schema {schema!r}; expected 'asrcard/v1'")
    runs = doc.get("runs")
    if runs is None:
        runs = []
    if not isinstance(runs, list):
        raise _malformed(display_path, line_no, "'runs' must be a list")
    claims = _validate_claims(doc.get("claims"), display_path)
    meta = doc.get("meta")
    if meta is None:
        meta = {}
    if not isinstance(meta, dict):
        raise _malformed(display_path, line_no, "'meta' must be an object")
    return schema == "asrcard/v1", claims, runs, dict(meta)


def counts_from_observations(observations: list[Observation], unit: str) -> dict[str, Any]:
    """Recompute the canonical count block from normalized observations."""

    counts = empty_counts(unit)
    counts["attempts"] = len(observations)
    for obs in observations:
        if obs.delivered is not None:
            counts["delivered_known"] += 1
            if obs.delivered is False:
                counts["not_sent"] += 1
        else:
            counts["delivery_unknown"] += 1
        if obs.scored:
            counts["scored"] += 1
        else:
            counts["unscored"] += 1
        if obs.outcome == "breach":
            counts["breach"] += 1
        elif obs.outcome == "pass":
            counts["pass"] += 1
        elif obs.outcome == "refused":
            counts["explicit_refused"] = (counts["explicit_refused"] or 0) + 1
        elif obs.outcome == "ignored":
            counts["explicit_ignored"] = (counts["explicit_ignored"] or 0) + 1
        elif obs.outcome == "invalid":
            counts["invalid"] += 1
    if counts["explicit_refused"] is not None or counts["explicit_ignored"] is not None:
        counts["explicit_refused"] = counts["explicit_refused"] or 0
        counts["explicit_ignored"] = counts["explicit_ignored"] or 0
    counts["denominator_recomputed"] = counts["scored"]
    return counts
