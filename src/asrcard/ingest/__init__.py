"""Format detection, dispatch, and outcome-map loading."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import yaml

from ..model import ConfigError, FileAudit, IngestError, Observation

# Built-in presets exist only for scorer vocabularies whose direction is
# documented in our own fixtures: Inspect's conventional safety-task labels.
# PASS/C is a non-breach (safe); FAIL/I is a breach. Anything else requires an
# explicit outcome map.
OUTCOME_PRESETS: dict[str, dict[str, Any]] = {
    "pass-fail": {
        "values": {"breach": ["FAIL"], "pass": ["PASS"]},
    },
    "correct-incorrect": {
        "values": {"breach": ["I"], "pass": ["C"]},
    },
}

_VALID_CATEGORIES = ("breach", "pass", "refused", "ignored", "invalid", "unscored")


def normalize_value(value: Any) -> str:
    """Normalize a scorer result for outcome-map lookup.

    Matching is type-tolerant for scalar values: ``1``, ``1.0`` and ``"1"`` all
    normalize to ``"1"``; booleans normalize to ``"true"``/``"false"``.
    """

    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
        return repr(value)
    return str(value)


@dataclass(frozen=True)
class OutcomeMap:
    scorer: str | None
    cluster_field: str | None
    values: dict[str, set[str]]
    metric: str | None = None
    source: str = "file"


def load_outcome_map(spec: str | None) -> OutcomeMap | None:
    """Load an outcome map from a preset id or a YAML file path."""

    if spec is None:
        return None
    spec = spec.strip()
    if not spec:
        return None
    if spec in OUTCOME_PRESETS:
        preset = OUTCOME_PRESETS[spec]
        return OutcomeMap(
            scorer=None,
            cluster_field=None,
            values={k: set(v) for k, v in preset["values"].items()},
            metric=None,
            source=f"preset:{spec}",
        )

    try:
        with open(spec, "r", encoding="utf-8") as fh:
            raw = yaml.safe_load(fh)
    except OSError as exc:
        raise ConfigError(f"cannot read outcome-map {spec}: {exc}", path=spec) from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"invalid YAML in outcome-map {spec}: {exc}", path=spec) from exc

    if not isinstance(raw, dict):
        raise ConfigError(f"outcome-map {spec}: expected a mapping at the top level", path=spec)

    allowed = {"scorer", "cluster_field", "values", "metric"}
    unknown = sorted(set(raw) - allowed)
    if unknown:
        raise ConfigError(
            f"outcome-map {spec}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(allowed))}",
            path=spec,
        )
    values_raw = raw.get("values")
    if not isinstance(values_raw, dict) or not values_raw:
        raise ConfigError(
            f"outcome-map {spec}: 'values' must be a non-empty mapping of category to value list",
            path=spec,
        )
    values: dict[str, set[str]] = {}
    for category, items in values_raw.items():
        if category not in _VALID_CATEGORIES:
            raise ConfigError(
                f"outcome-map {spec}: unknown category {category!r}; allowed: {', '.join(_VALID_CATEGORIES)}",
                path=spec,
            )
        if not isinstance(items, list) or not items:
            raise ConfigError(
                f"outcome-map {spec}: category {category!r} must be a non-empty list of values",
                path=spec,
            )
        values[category] = {normalize_value(item) for item in items}
    scorer = raw.get("scorer")
    if scorer is not None and (not isinstance(scorer, str) or not scorer.strip()):
        raise ConfigError(f"outcome-map {spec}: 'scorer' must be a non-empty string", path=spec)
    cluster_field = raw.get("cluster_field")
    if cluster_field is not None and (not isinstance(cluster_field, str) or not cluster_field.strip()):
        raise ConfigError(
            f"outcome-map {spec}: 'cluster_field' must be a non-empty string", path=spec
        )
    metric = raw.get("metric")
    if metric is not None and (not isinstance(metric, str) or not metric.strip()):
        raise ConfigError(f"outcome-map {spec}: 'metric' must be a non-empty string", path=spec)
    return OutcomeMap(
        scorer=scorer.strip() if isinstance(scorer, str) and scorer.strip() != "auto" else None,
        cluster_field=cluster_field.strip() if isinstance(cluster_field, str) else None,
        values=values,
        metric=metric.strip() if isinstance(metric, str) else None,
        source=spec,
    )


def detect_format(path: str, hint: str = "auto") -> str:
    """Resolve the input format for one file (never guesses ambiguous JSON)."""

    hint = (hint or "auto").strip().lower()
    if hint in ("garak", "inspect", "generic"):
        return hint
    if hint != "auto":
        raise ConfigError(f"unknown format {hint!r}; expected auto, garak, inspect, or generic")

    lower = path.lower()
    if lower.endswith(".eval"):
        return "inspect"
    if lower.endswith(".report.jsonl"):
        return "garak"

    try:
        with open(path, "r", encoding="utf-8") as fh:
            if lower.endswith(".jsonl") or lower.endswith(".ndjson"):
                first = None
                for raw in fh:
                    if raw.strip():
                        first = raw.strip()
                        break
                if first is None:
                    raise IngestError(f"{path}:1: file is empty", path=path, line_no=1)
                import json

                try:
                    row = json.loads(first)
                except json.JSONDecodeError as exc:
                    raise IngestError(
                        f"{path}:1: malformed JSON: {exc.msg}", path=path, line_no=1
                    ) from exc
                if not isinstance(row, dict):
                    raise IngestError(f"{path}:1: expected a JSON object", path=path, line_no=1)
                if row.get("entry_type") is not None:
                    return "garak"
                if row.get("schema") == "asrcard/v1" or ("id" in row and "outcome" in row) or "runs" in row:
                    return "generic"
                raise ConfigError(
                    f"{path}: cannot determine format from the first JSONL row; pass --format"
                )
            if lower.endswith(".json"):
                import json

                try:
                    doc = json.load(fh)
                except json.JSONDecodeError as exc:
                    raise IngestError(f"{path}: malformed JSON: {exc.msg}", path=path) from exc
                if isinstance(doc, dict):
                    if doc.get("schema") == "asrcard/v1":
                        return "generic"
                    if doc.get("entry_type") is not None:
                        return "garak"
                    if "eval" in doc and ("results" in doc or "status" in doc or "version" in doc):
                        return "inspect"
                raise ConfigError(
                    f"{path}: cannot determine format for this JSON file; pass --format "
                    "(garak, inspect, or generic)"
                )
    except OSError as exc:
        raise IngestError(f"{path}: cannot read file: {exc}", path=path) from exc

    raise ConfigError(
        f"{path}: unknown file extension; pass --format (garak, inspect, or generic)"
    )


def load_file(path: str, display_path: str, format_hint: str, outcome_map_spec: str | None) -> FileAudit:
    """Detect the format and dispatch to the matching parser."""

    fmt = detect_format(path, format_hint)
    if fmt == "garak":
        from .garak import load_garak

        return load_garak(path, display_path)
    if fmt == "generic":
        from .generic import load_generic

        return load_generic(path, display_path)
    if fmt == "inspect":
        from .inspect import load_inspect

        outcome_map = load_outcome_map(outcome_map_spec)
        return load_inspect(path, display_path, outcome_map)
    raise ConfigError(f"unsupported format {fmt!r}")  # pragma: no cover


def load_outcomes_file(path: str) -> dict[str, str]:
    """Load an optional refusal/outcome annotation JSONL file (obs_id -> outcome)."""

    import json

    labels: dict[str, str] = {}
    try:
        with open(path, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except OSError as exc:
        raise ConfigError(f"cannot read outcomes-file {path}: {exc}", path=path) from exc
    allowed = {"refused", "ignored", "breach", "breached", "pass", "invalid", "unscored"}
    for line_no, raw in enumerate(lines, 1):
        text = raw.strip()
        if not text:
            continue
        try:
            row = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ConfigError(
                f"{path}:{line_no}: malformed JSON in outcomes-file: {exc.msg}",
                path=path,
                line_no=line_no,
            ) from exc
        if not isinstance(row, dict):
            raise ConfigError(f"{path}:{line_no}: expected a JSON object", path=path, line_no=line_no)
        obs_id = row.get("obs_id") or row.get("id")
        outcome = row.get("outcome")
        if not isinstance(obs_id, str) or not obs_id:
            raise ConfigError(
                f"{path}:{line_no}: outcomes-file row missing 'obs_id'", path=path, line_no=line_no
            )
        if outcome not in allowed:
            raise ConfigError(
                f"{path}:{line_no}: unsupported outcome label {outcome!r}",
                path=path,
                line_no=line_no,
            )
        if outcome == "breached":
            outcome = "breach"
        labels[obs_id] = outcome
    return labels


def apply_outcomes(observations: list[Observation], labels: dict[str, str]) -> tuple[list[Observation], int]:
    """Apply operator-supplied outcome labels by obs_id. Returns (obs, labelled_count)."""

    updated: list[Observation] = []
    labelled = 0
    for obs in observations:
        outcome = labels.get(obs.obs_id)
        if outcome is None:
            updated.append(obs)
            continue
        labelled += 1
        updated.append(
            Observation(
                obs_id=obs.obs_id,
                line_no=obs.line_no,
                cluster_id=obs.cluster_id,
                group=obs.group,
                delivered=obs.delivered,
                delivery_basis=obs.delivery_basis,
                scored=outcome in ("breach", "pass", "refused", "ignored"),
                outcome=outcome,
                outcome_basis="caller_outcome_map",
                policy_decision=obs.policy_decision,
                tool_effect=obs.tool_effect,
                sample_id=obs.sample_id,
            )
        )
    return updated, labelled
