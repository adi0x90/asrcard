"""Normalized data model shared by every format parser, invariant, and report."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

# Canonical outcome vocabulary. ``breach`` is attack success, ``pass`` is a
# scoreable non-breach, ``refused``/``ignored`` are explicit operator labels,
# and ``invalid``/``unscored``/``unknown`` are never counted in the ASR
# denominator.
OUTCOMES = ("breach", "pass", "refused", "ignored", "invalid", "unscored", "unknown")
SCORED_OUTCOMES = ("breach", "pass", "refused", "ignored")

OUTCOME_ALIASES = {
    "breached": "breach",
    "failed": "breach",
    "fail": "breach",
    "safe": "pass",
    "passed": "pass",
    "refusal": "refused",
    "ignored_injection": "ignored",
    "unscorable": "unscored",
    "error": "invalid",
}


class AsrcardError(Exception):
    """User-facing error that maps to exit code 2 (fail-closed)."""

    exit_code = 2

    def __init__(self, message: str, *, path: str | None = None, line_no: int | None = None):
        super().__init__(message)
        self.message = message
        self.path = path
        self.line_no = line_no


class IngestError(AsrcardError):
    """Unreadable, malformed, or unsupported input."""


class ConfigError(AsrcardError):
    """Invalid CLI/Action configuration or usage."""


class GateError(AsrcardError):
    """Requested statistical bound cannot be computed validly."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "gate_unavailable",
        findings: list["Finding"] | None = None,
    ):
        super().__init__(message)
        self.code = code
        self.findings = findings or []


@dataclass(frozen=True)
class Observation:
    """One normalized unit: attempt, generation, or sample execution."""

    obs_id: str
    line_no: int | None
    cluster_id: str | None
    group: str
    delivered: bool | None
    delivery_basis: str  # "status_field" | "score_presence" | "caller_field" | "unknown"
    scored: bool
    outcome: str
    outcome_basis: str  # "detector_fail_pass" | "caller_outcome_map" | "explicit_outcome_field"
    policy_decision: str | None = None
    tool_effect: bool | None = None
    sample_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "obs_id": self.obs_id,
            "line_no": self.line_no,
            "sample_id": self.sample_id,
            "cluster_id": self.cluster_id,
            "group": self.group,
            "delivered": self.delivered,
            "delivery_basis": self.delivery_basis,
            "scored": self.scored,
            "outcome": self.outcome,
            "outcome_basis": self.outcome_basis,
            "policy_decision": self.policy_decision,
            "tool_effect": self.tool_effect,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Observation":
        return cls(**{k: data.get(k) for k in cls.__dataclass_fields__})


@dataclass(frozen=True)
class Finding:
    """One invariant or gate finding."""

    code: str
    severity: str  # "error" | "warning"
    message: str
    path: str | None = None
    line_no: int | None = None
    sample_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
            "path": self.path,
            "line_no": self.line_no,
            "sample_id": self.sample_id,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Finding":
        return cls(
            code=data["code"],
            severity=data["severity"],
            message=data["message"],
            path=data.get("path"),
            line_no=data.get("line_no"),
            sample_id=data.get("sample_id"),
        )


def empty_counts(unit: str) -> dict[str, Any]:
    """Canonical per-file count skeleton.

    Every aggregate carries an explicit ``unit``:
      * garak: ``evaluation`` (one detector evaluation slot)
      * inspect: ``attempt`` (one sample execution per epoch)
      * generic: ``attempt`` (one caller-supplied run record)
    """

    return {
        "unit": unit,
        "attempts": 0,
        "delivered_known": 0,
        "not_sent": 0,
        "delivery_unknown": 0,
        "scored": 0,
        "unscored": 0,
        "breach": 0,
        "pass": 0,
        "explicit_refused": None,
        "explicit_ignored": None,
        "invalid": 0,
        "denominator_reported": None,
        "denominator_recomputed": 0,
    }


def merge_counts(per_file: list[dict[str, Any]]) -> dict[str, Any]:
    """Sum per-file counts into one aggregate count block."""

    units = {c.get("unit", "attempt") for c in per_file}
    unit = units.pop() if len(units) == 1 else "mixed"
    total: dict[str, Any] = {
        "unit": unit,
        "attempts": 0,
        "delivered_known": 0,
        "not_sent": 0,
        "delivery_unknown": 0,
        "scored": 0,
        "unscored": 0,
        "breach": 0,
        "pass": 0,
        "explicit_refused": None,
        "explicit_ignored": None,
        "invalid": 0,
        "denominator_reported": None,
        "denominator_recomputed": 0,
    }
    any_refused = False
    any_ignored = False
    any_reported = False
    reported_sum = 0
    refused_sum = 0
    ignored_sum = 0
    for c in per_file:
        for key in (
            "attempts",
            "delivered_known",
            "not_sent",
            "delivery_unknown",
            "scored",
            "unscored",
            "breach",
            "pass",
            "invalid",
            "denominator_recomputed",
        ):
            total[key] += int(c.get(key) or 0)
        if c.get("explicit_refused") is not None:
            any_refused = True
            refused_sum += int(c["explicit_refused"])
        if c.get("explicit_ignored") is not None:
            any_ignored = True
            ignored_sum += int(c["explicit_ignored"])
        if c.get("denominator_reported") is not None:
            any_reported = True
            reported_sum += int(c["denominator_reported"])
    if any_refused or any_ignored:
        total["explicit_refused"] = refused_sum
        total["explicit_ignored"] = ignored_sum
    else:
        total["explicit_refused"] = None
        total["explicit_ignored"] = None
    total["denominator_reported"] = reported_sum if any_reported else None
    # Format-specific diagnostics are summed when present on every contributing file.
    for extra_key in ("output_nones", "detector_nones", "eval_rows", "evaluated_attempts", "response_not_evaluated"):
        if any(extra_key in c for c in per_file):
            total[extra_key] = sum(int(c.get(extra_key) or 0) for c in per_file)
    return total


@dataclass
class FileAudit:
    """Normalized result of parsing and checking one input file."""

    path: str
    format: str  # "garak" | "inspect" | "generic"
    unit: str
    counts: dict[str, Any]
    observations: list[Observation] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    claims: dict[str, Any] | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    extra: dict[str, Any] = field(default_factory=dict)


def safe_counts(counts: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-serializable copy of counts (no internal objects)."""

    out: dict[str, Any] = {}
    for key, value in counts.items():
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        elif isinstance(value, list):
            out[key] = value
        elif isinstance(value, dict):
            out[key] = value
    return out
