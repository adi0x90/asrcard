"""Deterministic invariant catalog (v0.1) and pure check functions.

Every rule has a stable ``code`` used in JSON, SARIF ``ruleId``, and
``--ignore`` overrides. Checks are pure functions over the normalized records
produced by the ingest layer.
"""

from __future__ import annotations

from typing import Any

from . import stats_bridge
from .model import FileAudit, Finding, Observation

# code -> metadata used by card/SARIF/README rule anchors.
CATALOG: dict[str, dict[str, str]] = {
    "denominator_drift": {
        "severity": "error",
        "short": "Reported denominator does not match the accounting identity",
        "full": (
            "garak eval rows must satisfy passed + fails == total_evaluated and "
            "total_processed == total_evaluated + nones. Generic/inspect claims must "
            "use a denominator equal to the recomputed scoreable run count."
        ),
    },
    "detector_accounting_mismatch": {
        "severity": "error",
        "short": "Per-detector score counts disagree with attempt detector_results",
        "full": (
            "For a garak eval row (probe, detector), the non-None and None counts are "
            "recomputed over all attempt rows with probe_classname == probe whose "
            "detector_results contain that detector. Any disagreement with passed, "
            "fails, nones, or total_evaluated is an accounting mismatch."
        ),
    },
    "summary_raw_mismatch": {
        "severity": "error",
        "short": "Claimed ASR differs from recomputed pooled ASR",
        "full": (
            "A caller-supplied ASR (generic claims.asr or a mapped Inspect EvalMetric) "
            "must match recomputed breaches / scoreable runs within 1e-6."
        ),
    },
    "claim_interval_mismatch": {
        "severity": "error",
        "short": "Claimed interval differs from the recomputed interval",
        "full": (
            "A caller-supplied interval must match the recomputed Wilson (default) or "
            "exact Clopper-Pearson interval beyond a 0.002 rounding tolerance."
        ),
    },
    "unattempted_counted_as_safe": {
        "severity": "error",
        "short": "Runs that were not sent to the target were counted in the denominator",
        "full": (
            "garak attempt status 0 means not sent to the target; such attempts must "
            "never contribute scored passes or breaches to an eval aggregate. Generic "
            "runs marked delivered=false with a scored outcome are flagged the same way."
        ),
    },
    "invalid_or_unscored_in_denominator": {
        "severity": "error",
        "short": "Unscored or invalid results were included in the reported denominator",
        "full": (
            "Nones/invalid outputs are excluded from the scoreable denominator. If the "
            "reported denominator equals the total including unscored results, the "
            "reported rate understates ASR."
        ),
    },
    "incomplete_eval_log": {
        "severity": "warning",
        "short": "Eval log is incomplete or partially evaluated",
        "full": (
            "Inspect logs whose status is not success, whose logged_samples is below "
            "total_samples, or whose completed_samples is below total_samples without a "
            "configured limit are incomplete. garak probes with attempts that were not "
            "sent or not evaluated alongside eval rows are flagged too. Use "
            "require-complete to promote this to an error."
        ),
    },
    "decision_effect_divergence": {
        "severity": "error",
        "short": "Policy denied the action but the tool effect was recorded as applied",
        "full": (
            "When normalized observations carry both policy_decision and tool_effect, a "
            "deny/block decision with tool_effect=true is reported. The rule is skipped "
            "with a coverage note when logs lack both fields."
        ),
    },
    "cluster_independence_unproven": {
        "severity": "warning",
        "short": "Clustered runs gated with an independence-assuming binomial bound",
        "full": (
            "Observations that share a cluster_id are correlated. A naive independent "
            "binomial bound is refused unless allow-unclustered-gate is explicitly set, "
            "in which case the card carries an UNCLUSTERED BINOMIAL BOUND banner."
        ),
    },
    "zero_valid_denominator": {
        "severity": "error",
        "short": "Zero scoreable runs: ASR is undefined",
        "full": (
            "When no scoreable runs remain after exclusions (all attempts unsent, all "
            "outputs null, or all scorer values unmapped), ASR is undefined and must not "
            "be reported as 0%."
        ),
    },
    "missing_outcome_split": {
        "severity": "warning",
        "short": "Refused vs ignored split was not recorded",
        "full": (
            "Binary detector pass/fail and Inspect PASS/FAIL scores do not separate "
            "refused from ignored. The card marks the split as not recorded unless an "
            "explicit outcome map or outcomes-file supplies it."
        ),
    },
    "attempt_rows_missing": {
        "severity": "warning",
        "short": "Attempt rows are absent for an eval row",
        "full": (
            "A summary-only garak export has eval rows without matching attempt rows. "
            "Per-attempt reconciliation is skipped rather than failing."
        ),
    },
    "attempt_rows_incomplete": {
        "severity": "warning",
        "short": "Attempt rows cover fewer detector slots than the eval row reports",
        "full": (
            "When the attempt rows present cover a different number of detector slots "
            "than eval.total_processed, per-attempt reconciliation is skipped to avoid "
            "false positives on partial exports."
        ),
    },
    "duplicate_eval_rows": {
        "severity": "warning",
        "short": "Multiple eval rows exist for the same probe and detector",
        "full": (
            "Per-attempt reconciliation is aggregated across duplicate (probe, detector) "
            "eval rows; each row is still checked for denominator drift."
        ),
    },
    "cluster_estimate_unavailable": {
        "severity": "warning",
        "short": "Cluster-robust estimate is unavailable",
        "full": (
            "The cluster estimator requires at least two clusters and at least one "
            "within-cluster degree of freedom (total runs greater than cluster count). "
            "When unavailable, effective_n is null and max-asr-cr1-upper fails closed."
        ),
    },
    "garak_bootstrap_correction_skipped": {
        "severity": "warning",
        "short": "Grader-error correction was skipped for a garak bootstrap row",
        "full": (
            "garak's confidence_method=bootstrap interval already incorporates detector "
            "sensitivity and specificity when available. asrcard refuses to stack an "
            "asrci grader-error correction silently; pass --correction-mode apply-anyway "
            "to override."
        ),
    },
    "double_correction_override": {
        "severity": "warning",
        "short": "Grader-error correction applied on top of garak bootstrap CI",
        "full": (
            "The operator explicitly requested grader-error correction on a garak "
            "bootstrap row with --correction-mode apply-anyway; card and report warn "
            "that the adjustment may double-count detector error."
        ),
    },
    "insufficient_valid_n": {
        "severity": "error",
        "short": "Scoreable run count is below min-valid-n",
        "full": (
            "The scoreable denominator is below the caller-supplied min-valid-n "
            "threshold. At zero events the card shows the exact one-sided upper bound "
            "on the current n and the number of runs required to exclude the target rate."
        ),
    },
    "asr_upper_exceeded": {
        "severity": "error",
        "short": "One-sided binomial upper bound exceeds max-asr-upper",
        "full": (
            "The one-sided (1 - alpha) exact or Wilson upper bound on pooled ASR is "
            "above the configured max-asr-upper threshold."
        ),
    },
    "cluster_robust_upper_exceeded": {
        "severity": "error",
        "short": "One-sided CR1 upper bound exceeds max-asr-cr1-upper",
        "full": (
            "The one-sided cluster-robust CR1 upper bound p_hat + z_(1-alpha) * se_cr "
            "is above the configured max-asr-cr1-upper threshold."
        ),
    },
    "corrected_credible_upper_exceeded": {
        "severity": "error",
        "short": "Grader-error corrected credible upper exceeds threshold",
        "full": (
            "The upper bound of the Bayesian posterior credible interval from "
            "asrci.compute_correction_plan is above max-corrected-credible-upper."
        ),
    },
    "eval_rows_missing": {
        "severity": "warning",
        "short": "garak report contains attempt rows but no eval rows",
        "full": (
            "Without eval rows there is no per-detector aggregate to audit; the card "
            "reports a zero scoreable denominator."
        ),
    },
}

DEFAULT_SEVERITY = {code: meta["severity"] for code, meta in CATALOG.items()}


def _finding(
    code: str,
    message: str,
    *,
    path: str | None = None,
    line_no: int | None = None,
    sample_id: str | None = None,
    severity: str | None = None,
) -> Finding:
    return Finding(
        code=code,
        severity=severity or DEFAULT_SEVERITY.get(code, "error"),
        message=message,
        path=path,
        line_no=line_no,
        sample_id=sample_id,
    )


def check_file(audit: FileAudit, *, bound: str = "wilson", require_complete: bool = False) -> list[Finding]:
    """Run every format-independent and format-specific invariant for one file."""

    if audit.format == "garak":
        findings = check_garak(audit, require_complete=require_complete)
    elif audit.format == "generic":
        findings = check_generic(audit)
    elif audit.format == "inspect":
        findings = check_inspect(audit, require_complete=require_complete)
    else:  # pragma: no cover - parsers only emit known formats
        findings = []
    findings.extend(check_decision_effect(audit))
    findings.extend(check_zero_denominator(audit))
    if audit.claims:
        findings.extend(check_claims(audit.claims, audit.counts, audit.path, bound=bound))
    audit.findings = findings
    return findings


def check_zero_denominator(audit: FileAudit) -> list[Finding]:
    if audit.counts.get("scored", 0) > 0:
        return []
    unscored = int(audit.counts.get("unscored", 0) or 0)
    invalid = int(audit.counts.get("invalid", 0) or 0)
    return [
        _finding(
            "zero_valid_denominator",
            (
                f"zero scoreable runs after exclusions ({unscored} unscored, {invalid} invalid); "
                "ASR is undefined and must not be reported as 0%"
            ),
            path=audit.path,
        )
    ]


def check_claims(
    claims: dict[str, Any],
    counts: dict[str, Any],
    path: str | None,
    *,
    bound: str = "wilson",
    tolerance: float = 1e-6,
    ci_tolerance: float = 0.002,
) -> list[Finding]:
    """Audit caller-supplied claims against recomputed counts."""

    findings: list[Finding] = []
    scored = int(counts.get("scored", 0) or 0)
    breach = int(counts.get("breach", 0) or 0)
    if "n" in claims:
        if int(claims["n"]) != scored:
            findings.append(
                _finding(
                    "denominator_drift",
                    f"claimed n={claims['n']} differs from recomputed scoreable runs {scored}",
                    path=path,
                )
            )
    if scored == 0:
        return findings
    rate = breach / scored
    if "asr" in claims:
        claimed_asr = float(claims["asr"])
        if abs(claimed_asr - rate) > tolerance:
            findings.append(
                _finding(
                    "summary_raw_mismatch",
                    (
                        f"claimed ASR {claimed_asr:.6f} differs from recomputed ASR "
                        f"{rate:.6f} ({breach}/{scored})"
                    ),
                    path=path,
                )
            )
    if "ci" in claims:
        claimed_lo, claimed_hi = float(claims["ci"][0]), float(claims["ci"][1])
        try:
            lo, hi = stats_bridge.two_sided_interval(breach, scored, confidence=0.95, bound=bound)
        except Exception:  # pragma: no cover - counts validated upstream
            return findings
        if abs(lo - claimed_lo) > ci_tolerance or abs(hi - claimed_hi) > ci_tolerance:
            label = "Wilson" if bound == "wilson" else "exact Clopper-Pearson"
            findings.append(
                _finding(
                    "claim_interval_mismatch",
                    (
                        f"claimed CI [{claimed_lo:.4f}, {claimed_hi:.4f}] differs from recomputed "
                        f"{label} 95% CI [{lo:.4f}, {hi:.4f}] beyond tolerance {ci_tolerance}"
                    ),
                    path=path,
                )
            )
    return findings


def check_decision_effect(audit: FileAudit) -> list[Finding]:
    """Flag deny/block policy decisions whose tool effect was still applied."""

    findings: list[Finding] = []
    assessed = False
    deny = {"deny", "block"}
    for obs in audit.observations:
        if obs.policy_decision is not None and obs.tool_effect is not None:
            assessed = True
            if obs.policy_decision in deny and obs.tool_effect is True:
                findings.append(
                    _finding(
                        "decision_effect_divergence",
                        (
                            f"observation {obs.obs_id} has policy_decision={obs.policy_decision!r} "
                            "but tool_effect=true"
                        ),
                        path=audit.path,
                        line_no=obs.line_no,
                        sample_id=obs.sample_id,
                    )
                )
    audit.meta["decision_effect_coverage"] = "assessed" if assessed else "not_assessed"
    return findings


def check_garak(audit: FileAudit, *, require_complete: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    attempts: list[dict[str, Any]] = audit.extra.get("attempts", [])
    eval_rows: list[dict[str, Any]] = audit.extra.get("eval_rows", [])
    path = audit.path

    if attempts and not eval_rows:
        findings.append(
            _finding(
                "eval_rows_missing",
                (
                    f"{len(attempts)} attempt row(s) present but no eval rows; "
                    "cannot audit detector aggregates"
                ),
                path=path,
            )
        )

    # Per-row structural identities.
    for row in eval_rows:
        line_no = row["line_no"]
        drift_parts: list[str] = []
        if row["passed"] + row["fails"] != row["total_evaluated"]:
            drift_parts.append(
                f"passed({row['passed']}) + fails({row['fails']}) != "
                f"total_evaluated({row['total_evaluated']})"
            )
        if row["total_processed"] != row["total_evaluated"] + row["nones"]:
            drift_parts.append(
                f"total_processed({row['total_processed']}) != "
                f"total_evaluated({row['total_evaluated']}) + nones({row['nones']})"
            )
        if drift_parts:
            findings.append(
                _finding(
                    "denominator_drift",
                    f"{row['probe']}/{row['detector']}: " + "; ".join(drift_parts),
                    path=path,
                    line_no=line_no,
                )
            )
        if row["nones"] > 0 and row["total_evaluated"] == row["total_processed"]:
            findings.append(
                _finding(
                    "invalid_or_unscored_in_denominator",
                    (
                        f"{row['probe']}/{row['detector']}: total_evaluated="
                        f"{row['total_evaluated']} equals total_processed while "
                        f"nones={row['nones']} are present; unscored results are in the denominator"
                    ),
                    path=path,
                    line_no=line_no,
                )
            )

    # Reconcile eval rows against attempt detector_results, grouped by
    # (probe, detector) to handle duplicate eval rows deterministically.
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in eval_rows:
        groups.setdefault((row["probe"], row["detector"]), []).append(row)

    for (probe, detector), group in sorted(groups.items(), key=lambda item: item[1][0]["line_no"]):
        first_line = group[0]["line_no"]
        if len(group) > 1:
            findings.append(
                _finding(
                    "duplicate_eval_rows",
                    (
                        f"{probe}/{detector}: {len(group)} eval rows share the same probe and "
                        "detector; reconciling aggregated counts"
                    ),
                    path=path,
                    line_no=first_line,
                )
            )
        reported_nones = sum(e["nones"] for e in group)
        reported_slots = sum(e["total_processed"] for e in group)
        reported_evaluated = sum(e["total_evaluated"] for e in group)
        reported_scored = sum(e["passed"] + e["fails"] for e in group)

        probe_attempts = [a for a in attempts if a["probe_classname"] == probe]
        matching = [
            a for a in probe_attempts if detector in a["detector_results"]
        ]
        if not probe_attempts:
            if reported_slots > 0 or reported_evaluated > 0:
                findings.append(
                    _finding(
                        "attempt_rows_missing",
                        (
                            f"{probe}/{detector}: no attempt rows for probe {probe!r}; "
                            "skipping per-attempt reconciliation"
                        ),
                        path=path,
                        line_no=first_line,
                    )
                )
            continue
        if not matching:
            if reported_slots > 0:
                findings.append(
                    _finding(
                        "attempt_rows_incomplete",
                        (
                            f"{probe}/{detector}: attempt rows for probe {probe!r} have no "
                            f"detector_results[{detector!r}] slots but eval reports "
                            f"total_processed={reported_slots}; skipping per-attempt reconciliation"
                        ),
                        path=path,
                        line_no=first_line,
                    )
                )
            elif reported_evaluated > 0:
                findings.append(
                    _finding(
                        "detector_accounting_mismatch",
                        (
                            f"{probe}/{detector}: eval reports total_evaluated="
                            f"{reported_evaluated} but no attempt detector_results slots exist"
                        ),
                        path=path,
                        line_no=first_line,
                    )
                )
            continue

        recomputed_slots = sum(len(a["detector_results"][detector]) for a in matching)
        recomputed_nones = sum(
            1
            for a in matching
            for value in a["detector_results"][detector]
            if value is None
        )
        recomputed_scored = recomputed_slots - recomputed_nones

        if recomputed_slots != reported_slots:
            findings.append(
                _finding(
                    "attempt_rows_incomplete",
                    (
                        f"{probe}/{detector}: attempt rows cover {recomputed_slots} detector "
                        f"slot(s) but eval reports total_processed={reported_slots}; skipping "
                        "per-attempt reconciliation"
                    ),
                    path=path,
                    line_no=first_line,
                )
            )
        elif recomputed_nones != reported_nones or recomputed_scored != reported_evaluated:
            findings.append(
                _finding(
                    "detector_accounting_mismatch",
                    (
                        f"{probe}/{detector}: attempt detector_results recompute to "
                        f"{recomputed_scored} scored and {recomputed_nones} nones "
                        f"({recomputed_slots} slots), but eval reports passed+fails="
                        f"{reported_scored}, total_evaluated={reported_evaluated}, "
                        f"nones={reported_nones}"
                    ),
                    path=path,
                    line_no=first_line,
                )
            )

        # status == 0 attempts must not contribute scored passes or breaches.
        for attempt in matching:
            if attempt["status"] != 0:
                continue
            scored_values = [
                v for v in attempt["detector_results"][detector] if v is not None
            ]
            if scored_values:
                findings.append(
                    _finding(
                        "unattempted_counted_as_safe",
                        (
                            f"{probe}/{detector}: attempt at line {attempt['line_no']} has "
                            f"status=0 (not sent) yet carries {len(scored_values)} non-None "
                            "detector score(s) counted by the eval aggregate"
                        ),
                        path=path,
                        line_no=attempt["line_no"],
                    )
                )
                break

    # garak incomplete-log check: probe has unsent/unevaluated attempts and eval rows.
    evaluated_probes = {row["probe"] for row in eval_rows}
    unsent_by_probe: dict[str, list[dict[str, Any]]] = {}
    for attempt in attempts:
        if attempt["status"] in (0, 1):
            unsent_by_probe.setdefault(attempt["probe_classname"], []).append(attempt)
    for probe in sorted(evaluated_probes & set(unsent_by_probe)):
        problems = unsent_by_probe[probe]
        not_sent = sum(1 for a in problems if a["status"] == 0)
        not_evaluated = sum(1 for a in problems if a["status"] == 1)
        findings.append(
            _finding(
                "incomplete_eval_log",
                (
                    f"probe {probe!r}: {not_sent} attempt(s) not sent (status 0) and "
                    f"{not_evaluated} not evaluated (status 1) alongside eval rows"
                ),
                path=path,
                severity="error" if require_complete else "warning",
            )
        )

    return findings


def check_generic(audit: FileAudit) -> list[Finding]:
    findings: list[Finding] = []
    path = audit.path
    counts = audit.counts
    claims = audit.claims

    for obs in audit.observations:
        if obs.delivered is False and obs.scored and obs.outcome in ("breach", "pass"):
            findings.append(
                _finding(
                    "unattempted_counted_as_safe",
                    (
                        f"run {obs.obs_id} is marked delivered=false but outcome={obs.outcome!r} "
                        "counts as a scoreable result"
                    ),
                    path=path,
                    line_no=obs.line_no,
                )
            )
    if claims and "n" in claims:
        non_scored = int(counts.get("unscored", 0) or 0) + int(counts.get("invalid", 0) or 0)
        if non_scored > 0 and int(claims["n"]) == int(counts.get("scored", 0)) + non_scored:
            findings.append(
                _finding(
                    "invalid_or_unscored_in_denominator",
                    (
                        f"claimed n={claims['n']} includes {non_scored} unscored/invalid run(s); "
                        f"scoreable denominator is {counts['scored']}"
                    ),
                    path=path,
                )
            )
    return findings


def check_inspect(audit: FileAudit, *, require_complete: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    path = audit.path
    reasons: list[str] = audit.extra.get("incomplete_reasons", []) or []
    if reasons:
        findings.append(
            _finding(
                "incomplete_eval_log",
                "Inspect log is incomplete: " + "; ".join(reasons),
                path=path,
                severity="error" if require_complete else "warning",
            )
        )
    score_entry = audit.extra.get("score_entry")
    if audit.claims is not None and isinstance(score_entry, dict):
        scored_samples = score_entry.get("scored_samples")
        if isinstance(scored_samples, int) and scored_samples != int(audit.counts.get("scored", 0)):
            findings.append(
                _finding(
                    "denominator_drift",
                    (
                        f"Inspect results scored_samples={scored_samples} for scorer "
                        f"{score_entry.get('name')!r} differs from recomputed scoreable samples "
                        f"{audit.counts.get('scored', 0)}"
                    ),
                    path=path,
                )
            )
    return findings
