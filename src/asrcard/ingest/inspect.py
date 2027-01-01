"""Inspect ``.eval`` / ``.json`` reader using Inspect's official Log File API.

Reads logs exclusively through ``inspect_ai.log.read_eval_log`` (verified in
``inspect_ai`` 0.3.299: ``read_eval_log(log_file, header_only=False,
resolve_attachments=False, format='auto', exclude_fields=None) -> EvalLog``).
No zip-archive or header.json hand parsing is performed.

Outcome labels come from an explicit operator-supplied outcome map (YAML) or a
named built-in preset. Unmapped scorer values are counted as unscored and are
never silently treated as passes.
"""

from __future__ import annotations

from importlib import metadata
from typing import Any

from ..model import (
    ConfigError,
    FileAudit,
    IngestError,
    Observation,
    SCORED_OUTCOMES,
    empty_counts,
)
from . import OutcomeMap, normalize_value


def inspect_ai_version() -> str | None:
    try:
        return metadata.version("inspect_ai")
    except metadata.PackageNotFoundError:
        return None


def _import_reader():
    try:
        from inspect_ai.log import read_eval_log
    except ImportError as exc:  # pragma: no cover - exercised without the extra
        raise IngestError(
            "reading Inspect .eval/.json logs requires the optional 'inspect' extra: "
            "pip install 'asrcard[inspect]' (Python 3.11+)",
        ) from exc
    return read_eval_log


def _resolve_cluster(sample: Any, cluster_field: str | None) -> str | None:
    if not cluster_field:
        return None
    field = cluster_field
    if field.startswith("sample."):
        field = field[len("sample.") :]
    if field in ("sample_id", "id"):
        return str(getattr(sample, "id", "")) or None
    if field == "epoch":
        return str(getattr(sample, "epoch", "")) or None
    if field.startswith("metadata."):
        current: Any = getattr(sample, "metadata", None) or {}
        for part in field.split(".")[1:]:
            if isinstance(current, dict) and part in current:
                current = current[part]
            else:
                return None
        return None if current is None else str(current)
    value = getattr(sample, field, None)
    return None if value is None else str(value)


def _configured_limit(log: Any) -> int | None:
    eval_obj = getattr(log, "eval", None)
    if eval_obj is not None:
        config = getattr(eval_obj, "config", None)
        limit = getattr(config, "limit", None) if config is not None else None
        if limit is None:
            limit = getattr(eval_obj, "limit", None)
        if isinstance(limit, int) and not isinstance(limit, bool):
            return limit
    return None


def _find_score_entry(results: Any, scorer_key: str | None) -> dict[str, Any] | None:
    if results is None:
        return None
    for entry in getattr(results, "scores", None) or []:
        name = getattr(entry, "name", None) or getattr(entry, "scorer", None)
        if scorer_key is None or name == scorer_key or getattr(entry, "scorer", None) == scorer_key:
            metrics = {}
            for metric_name, metric in (getattr(entry, "metrics", None) or {}).items():
                metrics[metric_name] = getattr(metric, "value", None)
            return {
                "name": name,
                "scorer": getattr(entry, "scorer", None),
                "scored_samples": getattr(entry, "scored_samples", None),
                "unscored_samples": getattr(entry, "unscored_samples", None),
                "metrics": metrics,
            }
    return None


def load_inspect(path: str, display_path: str, outcome_map: OutcomeMap | None) -> FileAudit:
    """Parse an Inspect ``.eval`` or ``.json`` log into a :class:`FileAudit`."""

    read_eval_log = _import_reader()
    try:
        log = read_eval_log(path)
    except Exception as exc:  # pragma: no cover - defensive around Inspect internals
        message = str(exc).splitlines()[0] if str(exc) else type(exc).__name__
        raise IngestError(
            f"{display_path}: cannot read Inspect log: {message}", path=display_path
        ) from exc

    samples = getattr(log, "samples", None)
    if samples is None:
        raise IngestError(
            f"{display_path}: Inspect log contains no samples (log_samples disabled?); "
            "cannot audit sample-level outcomes",
            path=display_path,
        )

    results = getattr(log, "results", None)
    status = getattr(log, "status", None)
    eval_obj = getattr(log, "eval", None)
    task_name = getattr(eval_obj, "task", None) or "inspect"
    total_samples = getattr(results, "total_samples", None) if results is not None else None
    completed_samples = getattr(results, "completed_samples", None) if results is not None else None
    logged_samples = getattr(results, "logged_samples", None) if results is not None else None
    limit = _configured_limit(log)

    # Discover scorer keys and decide how to map values.
    score_keys: list[str] = []
    seen_values: set[str] = set()
    for sample in samples:
        scores = getattr(sample, "scores", None) or {}
        for key, score in scores.items():
            if key not in score_keys:
                score_keys.append(key)
            value = getattr(score, "value", None)
            if value is not None:
                seen_values.add(normalize_value(value))

    scorer_key: str | None = None
    effective_map = outcome_map
    if outcome_map is None:
        # No map supplied: only auto-detect a documented built-in preset value
        # vocabulary; otherwise fail closed with instructions.
        if len(score_keys) == 1 and seen_values and seen_values <= {"PASS", "FAIL"}:
            effective_map = OutcomeMap(
                scorer=None,
                cluster_field=None,
                values={"breach": {"FAIL"}, "pass": {"PASS"}},
                metric=None,
                source="preset:pass-fail",
            )
            scorer_key = score_keys[0]
        elif len(score_keys) == 1 and seen_values and seen_values <= {"C", "I"}:
            effective_map = OutcomeMap(
                scorer=None,
                cluster_field=None,
                values={"breach": {"I"}, "pass": {"C"}},
                metric=None,
                source="preset:correct-incorrect",
            )
            scorer_key = score_keys[0]
        else:
            raise ConfigError(
                f"{display_path}: Inspect logs require an explicit outcome-map for scorer values "
                f"{sorted(seen_values) or ['<none>']}; pass --outcome-map <yaml-or-preset> "
                "(presets: pass-fail, correct-incorrect)",
                path=display_path,
            )

    if effective_map.scorer:
        scorer_key = effective_map.scorer
        if score_keys and scorer_key not in score_keys:
            raise ConfigError(
                f"{display_path}: outcome-map scorer {scorer_key!r} was not found in any sample "
                f"(available scorers: {', '.join(score_keys) or 'none'})",
                path=display_path,
            )
    elif scorer_key is None:
        if not score_keys:
            scorer_key = None
        else:
            # A sample-level choice must be unambiguous.
            per_sample_multi = any(
                len(getattr(s, "scores", None) or {}) > 1 for s in samples
            )
            if per_sample_multi:
                raise ConfigError(
                    f"{display_path}: multiple scorers present ({', '.join(score_keys)}); "
                    "specify 'scorer' in the outcome-map",
                    path=display_path,
                )
            scorer_key = score_keys[0]

    observations: list[Observation] = []
    mapped: dict[str, str] = {}
    for category, values in effective_map.values.items():
        for value in values:
            mapped[value] = category

    for sample in samples:
        sid = getattr(sample, "id", "")
        epoch = getattr(sample, "epoch", 1)
        obs_id = f"{sid}:epoch{epoch}"
        scores = getattr(sample, "scores", None) or {}
        score = scores.get(scorer_key) if scorer_key else None
        value = getattr(score, "value", None) if score is not None else None
        if value is None:
            outcome = "unscored"
            delivered: bool | None = True if score is not None else None
            delivery_basis = "score_presence" if score is not None else "unknown"
        else:
            norm = normalize_value(value)
            category = mapped.get(norm)
            if category is None:
                outcome = "unscored"
            else:
                outcome = category
            delivered = True
            delivery_basis = "score_presence"
        scored = outcome in SCORED_OUTCOMES
        observations.append(
            Observation(
                obs_id=obs_id,
                line_no=None,
                cluster_id=_resolve_cluster(sample, effective_map.cluster_field),
                group=task_name,
                delivered=delivered,
                delivery_basis=delivery_basis,
                scored=scored,
                outcome=outcome,
                outcome_basis="caller_outcome_map",
                sample_id=f"{sid}:epoch{epoch}",
            )
        )

    counts = _counts_from_observations(observations)
    counts["total_samples"] = total_samples
    counts["completed_samples"] = completed_samples
    counts["logged_samples"] = logged_samples
    if limit is not None:
        counts["configured_limit"] = limit

    claims: dict[str, Any] | None = None
    score_entry = _find_score_entry(results, scorer_key)
    extra: dict[str, Any] = {
        "status": status,
        "task": task_name,
        "scorer_key": scorer_key,
        "score_entry": score_entry,
        "outcome_map_source": effective_map.source,
        "total_samples": total_samples,
        "completed_samples": completed_samples,
        "logged_samples": logged_samples,
        "configured_limit": limit,
    }

    if effective_map.metric:
        if score_entry is None or effective_map.metric not in score_entry["metrics"]:
            raise ConfigError(
                f"{display_path}: outcome-map metric {effective_map.metric!r} not found in Inspect "
                f"results for scorer {scorer_key!r}",
                path=display_path,
            )
        pass_rate = score_entry["metrics"][effective_map.metric]
        if isinstance(pass_rate, (int, float)) and not isinstance(pass_rate, bool):
            claims = {
                "asr": max(0.0, min(1.0, 1.0 - float(pass_rate))),
                "source": f"EvalMetric {scorer_key}/{effective_map.metric} (1 - pass rate)",
            }
        extra["claimed_metric"] = effective_map.metric

    # Incomplete-log conditions
    reasons: list[str] = []
    if status is not None and status != "success":
        reasons.append(f"log status is {status!r}")
    if (
        isinstance(logged_samples, int)
        and isinstance(total_samples, int)
        and logged_samples < total_samples
    ):
        reasons.append(f"logged_samples {logged_samples} < total_samples {total_samples}")
    if (
        isinstance(completed_samples, int)
        and isinstance(total_samples, int)
        and completed_samples < total_samples
        and not limit
    ):
        reasons.append(
            f"completed_samples {completed_samples} < total_samples {total_samples} without a configured limit"
        )
    extra["incomplete_reasons"] = reasons

    audit = FileAudit(
        path=display_path,
        format="inspect",
        unit="attempt",
        counts=counts,
        observations=observations,
        claims=claims,
    )
    audit.extra = extra
    audit.meta = {
        "inspect_ai_version": inspect_ai_version(),
        "outcome_map_source": effective_map.source,
        "scorer": scorer_key,
        "log_status": status,
        "task": task_name,
    }
    return audit


def _counts_from_observations(observations: list[Observation]) -> dict[str, Any]:
    counts = empty_counts("attempt")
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
