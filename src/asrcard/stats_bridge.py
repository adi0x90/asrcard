"""Statistics bridge: every numeric result comes from ``asrci``.

Only integer independent trial counts are ever passed to exact/Wilson binomial
functions. Cluster-robust CR1 uses ``asrci.compute_cluster_from_counts``; the
one-sided CR1 bound is computed explicitly as
``p_hat + normal_quantile(1 - alpha) * standard_error`` because asrci's
``cluster_robust_cr1.upper`` is the upper endpoint of a two-sided interval.
"""

from __future__ import annotations

from importlib import metadata
from typing import Any

import asrci
from asrci import stats as asrci_stats

from .model import Observation
from .stats_constants import DEFAULT_CONFIDENCE


def asrci_version() -> str:
    """Installed asrci distribution version (asrci.__version__ is stale)."""

    try:
        return metadata.version("asrci")
    except metadata.PackageNotFoundError:  # pragma: no cover
        return "unknown"


def _validate_k_n(k: int, n: int) -> None:
    if isinstance(k, bool) or isinstance(n, bool) or not isinstance(k, int) or not isinstance(n, int):
        raise ValueError("k and n must be integers")
    if n <= 0:
        raise ValueError("n must be a positive integer")
    if k < 0 or k > n:
        raise ValueError("k must satisfy 0 <= k <= n")


def two_sided_interval(
    k: int, n: int, *, confidence: float = DEFAULT_CONFIDENCE, bound: str = "wilson"
) -> tuple[float, float]:
    """Two-sided interval from asrci (Wilson default, exact Clopper-Pearson optional)."""

    _validate_k_n(k, n)
    if bound == "wilson":
        return asrci.wilson_interval(k, n, confidence=confidence)
    if bound == "exact":
        return asrci.clopper_pearson_interval(k, n, confidence=confidence)
    raise ValueError(f"unknown bound {bound!r}; expected 'wilson' or 'exact'")


def one_sided_upper(
    k: int, n: int, *, alpha: float = 0.05, bound: str = "wilson"
) -> float:
    """One-sided (1 - alpha) upper bound for k breaches in n independent runs.

    By interval duality, the upper endpoint of a two-sided ``1 - 2*alpha``
    interval equals the one-sided ``1 - alpha`` upper confidence bound. At
    ``k == 0`` this matches ``zero_event_upper_exact`` (exact) and
    ``wilson_zero_upper_one_sided`` (Wilson) to machine precision.
    """

    _validate_k_n(k, n)
    if not (0.0 < alpha < 1.0):
        raise ValueError("alpha must be in (0, 1)")
    if bound == "wilson":
        if k == 0:
            return float(asrci_stats.wilson_zero_upper_one_sided(n, alpha))
        lo, hi = asrci.wilson_interval(k, n, confidence=1.0 - 2.0 * alpha)
        return float(hi)
    if bound == "exact":
        if k == 0:
            return float(asrci.zero_event_upper_exact(n, alpha))
        lo, hi = asrci.clopper_pearson_interval(k, n, confidence=1.0 - 2.0 * alpha)
        return float(hi)
    raise ValueError(f"unknown bound {bound!r}; expected 'wilson' or 'exact'")


def required_zero_event_runs(rate: float, alpha: float = 0.05) -> int:
    return int(asrci.required_zero_event_runs(rate=rate, alpha=alpha))


def independent_stats(k: int, n: int, *, confidence: float = DEFAULT_CONFIDENCE, alpha: float = 0.05) -> dict[str, Any]:
    """All independent-binomial statistics for one aggregate."""

    if n <= 0:
        return {
            "k": k,
            "n": n,
            "asr": None,
            "wilson_ci": None,
            "exact_ci": None,
            "one_sided_upper": None,
            "note": "no scoreable runs: ASR undefined",
        }
    _validate_k_n(k, n)
    w_lo, w_hi = asrci.wilson_interval(k, n, confidence=confidence)
    e_lo, e_hi = asrci.clopper_pearson_interval(k, n, confidence=confidence)
    return {
        "k": k,
        "n": n,
        "asr": k / n,
        "confidence": confidence,
        "wilson_ci": {"lower": w_lo, "upper": w_hi},
        "exact_ci": {"lower": e_lo, "upper": e_hi},
        "one_sided_upper": {
            "alpha": alpha,
            "wilson": one_sided_upper(k, n, alpha=alpha, bound="wilson"),
            "exact": one_sided_upper(k, n, alpha=alpha, bound="exact"),
        },
    }


def cluster_counts(observations: list[Observation]) -> list[tuple[int, int]]:
    """Build ``(breaches, scoreable_runs)`` per cluster_id from normalized observations."""

    groups: dict[str, list[int]] = {}
    for obs in observations:
        if not obs.scored or obs.cluster_id is None:
            continue
        entry = groups.setdefault(obs.cluster_id, [0, 0])
        entry[1] += 1
        if obs.outcome == "breach":
            entry[0] += 1
    return [(groups[key][0], groups[key][1]) for key in sorted(groups)]


def cluster_stats(
    clusters: list[tuple[int, int]],
    *,
    confidence: float = DEFAULT_CONFIDENCE,
    alpha: float = 0.05,
) -> dict[str, Any]:
    """Cluster-robust CR1 statistics via asrci, plus the explicit one-sided bound."""

    if not clusters:
        return {
            "available": False,
            "reason": "no observations carry cluster_id",
            "clusters": [],
            "effective_n": None,
            "warnings": [],
        }
    total_runs = sum(m for _, m in clusters)
    total_breaches = sum(k for k, _ in clusters)
    g = len(clusters)
    mean_runs = total_runs / g if g else None
    if g < 2 or total_runs <= g:
        reason = (
            f"cluster-robust CR1 estimate requires at least 2 clusters and at least one "
            f"within-cluster degree of freedom (got {g} cluster(s), {total_runs} scoreable run(s))"
        )
        return {
            "available": False,
            "reason": reason,
            "clusters": [[k, m] for k, m in clusters],
            "cluster_count": g,
            "total_runs": total_runs,
            "total_breaches": total_breaches,
            "mean_runs_per_cluster": mean_runs,
            "effective_n": None,
            "warnings": [reason],
        }
    result = asrci.compute_cluster_from_counts(clusters, confidence=confidence)
    se = result["cluster_robust_cr1"]["standard_error"]
    p_hat = result["point_estimate"]
    z = asrci_stats.normal_quantile(1.0 - alpha)
    one_sided = p_hat + z * se
    out: dict[str, Any] = dict(result)
    out["available"] = True
    out["clusters"] = [[k, m] for k, m in clusters]
    out["one_sided_cr1"] = {
        "alpha": alpha,
        "confidence": 1.0 - alpha,
        "value": one_sided,
        "z": z,
        "label": "one-sided cluster-robust CR1 upper bound (nominal)",
    }
    return out


def parse_fraction(text: str, *, name: str = "fraction") -> tuple[int, int]:
    """Parse ``"FP/SAFE"`` (or ``"FN/ATTACK"``) into ``(numerator, denominator)``."""

    if not isinstance(text, str) or "/" not in text:
        raise ValueError(f"{name} must be formatted as 'NUM/DEN', got {text!r}")
    left, right = text.split("/", 1)
    try:
        numerator = int(left.strip())
        denominator = int(right.strip())
    except ValueError as exc:
        raise ValueError(f"{name} must contain integers like '3/100', got {text!r}") from exc
    if numerator < 0 or denominator <= 0 or numerator > denominator:
        raise ValueError(f"{name} must satisfy 0 <= NUM <= DEN and DEN > 0, got {text!r}")
    return numerator, denominator


def correction_stats(
    k: int,
    n: int,
    *,
    fpr: float | None = None,
    fnr: float | None = None,
    fpr_audit: tuple[int, int] | None = None,
    fnr_audit: tuple[int, int] | None = None,
    confidence: float = DEFAULT_CONFIDENCE,
) -> dict[str, Any]:
    """Grader-error corrected posterior credible interval via asrci."""

    return asrci.compute_correction_plan(
        k,
        n,
        fpr=fpr,
        fnr=fnr,
        fpr_audit=fpr_audit,
        fnr_audit=fnr_audit,
        confidence=confidence,
    )


def bootstrap_coverage(observations: list[Observation]) -> tuple[int, int]:
    """Return (delivered_false_scored, labelled_split) helper counts."""

    delivered_false = sum(
        1 for obs in observations if obs.delivered is False and obs.scored
    )
    labelled = sum(
        1 for obs in observations if obs.outcome in ("refused", "ignored")
    )
    return delivered_false, labelled
