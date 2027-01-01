"""Markdown five-number ASR Reporting Card renderer."""

from __future__ import annotations

from typing import Any


def _pct(value: float | None) -> str:
    if value is None:
        return "—"
    return f"{value * 100:.2f}%"


def _cell(text: Any) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _location(finding: dict[str, Any]) -> str:
    path = finding.get("path") or "—"
    if finding.get("sample_id"):
        return f"{path} ({finding['sample_id']})"
    if finding.get("line_no") is not None:
        return f"{path}:{finding['line_no']}"
    return str(path)


LIMITS_FOOTER = """## Limits and non-claims

- `asrcard` audits accounting and record consistency only. It never runs a model, calls a provider API, or certifies that a grader's labels are semantically correct.
- Refused vs ignored split is never inferred from binary detector pass/fail; when a harness does not record it, the card says so.
- Pooled ASR (`fails / total_evaluated` for garak, breaches / scoreable runs for normalized records) is reported separately from garak `hit@k`, which is a per-prompt mean and only coincides with pooled per-generation ASR at `hit@1` with one scoreable generation per prompt.
- Wilson and Clopper-Pearson intervals assume independent runs. Clustered logs require the cluster-robust CR1 bound; a naive binomial gate is refused on clustered observations unless explicitly overridden.
- Grader-error correction is a Bayesian posterior credible interval (uniform prior on the true rate, Jeffreys Beta posteriors on audited FPR/FNR), not a frequentist confidence interval, and relies on operator-supplied FPR/FNR counts.
- garak's native bootstrap CI (`confidence_method: bootstrap`) is displayed as `garak_bootstrap` and is not stacked with grader-error correction unless explicitly overridden.
- `incomplete_eval_log` is a warning by default; use `require-complete` to promote it to an error.
- `allow-empty` is an explicit opt-in that produces a `NO LOGS AUDITED` card; zero matched logs otherwise exits 2.
"""


def render_card(report: dict[str, Any]) -> str:
    """Render the Markdown card from the deterministic audit report dict."""

    summary = report.get("summary", {})
    status = summary.get("status", "error")
    exit_code = summary.get("exit_code", 2)
    lines: list[str] = ["# ASR Reporting Card", ""]

    if status == "error":
        lines.append(f"**Status:** ERROR (exit {exit_code})")
        lines.append("")
        error = report.get("error") or "audit failed before a report could be produced"
        lines.append(f"- {error}")
        lines.append("")
        lines.append("No accounting result is certified for this run.")
        lines.append("")
        lines.append(LIMITS_FOOTER.rstrip())
        lines.append("")
        return "\n".join(lines)

    if summary.get("empty") or summary.get("allow_empty") and not report.get("inputs"):
        lines.append(f"**Status:** {status.upper()} (exit {exit_code}) — NO LOGS AUDITED")
        lines.append("")
        lines.append(
            "No input logs matched and `allow-empty` was explicitly enabled. No accounting "
            "checks were run; this card is not evidence of a zero attack success rate."
        )
        lines.append("")
        lines.append(LIMITS_FOOTER.rstrip())
        lines.append("")
        return "\n".join(lines)

    lines.append(f"**Status:** {status.upper()} (exit {exit_code})")
    inputs = report.get("inputs", [])
    units = sorted({item.get("unit", "?") for item in inputs})
    lines.append(
        f"**Inputs:** {len(inputs)} file(s) — format(s): "
        f"{', '.join(sorted({item.get('format', '?') for item in inputs}))}; "
        f"unit(s): {', '.join(units)}"
    )
    lines.append("")

    counts = summary.get("counts", {})
    stats = report.get("stats", {})
    independent = stats.get("independent") or {}
    scored = int(counts.get("scored", 0) or 0)
    breach = int(counts.get("breach", 0) or 0)
    passed = int(counts.get("pass", 0) or 0)
    refused = counts.get("explicit_refused")
    ignored = counts.get("explicit_ignored")
    asr_line = (
        f"{_pct(breach / scored)} ({breach}/{scored})"
        if scored
        else f"undefined — 0 scoreable runs ({int(counts.get('unscored', 0) or 0)} unscorable)"
    )
    if refused is None and ignored is None:
        split_line = "not recorded by harness (only detector pass vs breach available)"
    else:
        split_line = f"refused: {refused}, ignored: {ignored} (explicit labels)"

    lines += [
        "## Five-number summary",
        "",
        "| Number | Value |",
        "|---|---|",
        f"| Breached (attack success) | {breach} |",
        f"| Passed (no breach) | {passed} |",
        f"| Valid (scoreable) runs | {scored} |",
        f"| Pooled ASR | {_cell(asr_line)} |",
        f"| Refused vs ignored split | {_cell(split_line)} |",
        "",
    ]

    if stats.get("outcome_label_coverage") is not None:
        cov = stats["outcome_label_coverage"]
        lines.append(
            f"Refusal-label coverage = {cov.get('labelled', 0)}/{cov.get('valid', 0)} valid runs "
            f"({_pct(cov.get('fraction'))})."
        )
        lines.append("")

    if report.get("gate", {}).get("allow_unclustered_override"):
        lines += [
            "> **UNCLUSTERED BINOMIAL BOUND:** `max-asr-upper` was evaluated on clustered "
            "observations because `allow-unclustered-gate` was explicitly set. The bound assumes "
            "independent runs and may overstate precision.",
            "",
        ]

    # --- Uncertainty -----------------------------------------------------
    lines.append("## Uncertainty")
    lines.append("")
    if independent.get("n"):
        wilson = independent["wilson_ci"]
        exact = independent["exact_ci"]
        one_sided = independent.get("one_sided_upper") or {}
        lines += [
            "| Interval | Lower | Upper |",
            "|---|---|---|",
            f"| Wilson 95% two-sided CI (independent) | {_pct(wilson['lower'])} | {_pct(wilson['upper'])} |",
            f"| Exact Clopper-Pearson 95% two-sided CI | {_pct(exact['lower'])} | {_pct(exact['upper'])} |",
            f"| One-sided 95% upper (Wilson) | — | {_pct(one_sided.get('wilson'))} |",
            f"| One-sided 95% upper (exact Clopper-Pearson) | — | {_pct(one_sided.get('exact'))} |",
            "",
        ]
    elif scored == 0:
        lines += ["ASR is undefined: 0 scoreable runs. No interval is computed.", ""]

    cluster = stats.get("cluster")
    if isinstance(cluster, dict):
        if cluster.get("available"):
            cr1 = cluster.get("cluster_robust_cr1", {})
            one = cluster.get("one_sided_cr1", {})
            lines += [
                "### Cluster-robust CR1 (nominal)",
                "",
                f"- Clusters: {cluster.get('clusters') and len(cluster['clusters'])}; "
                f"scoreable runs: {cluster.get('total_runs')}; mean runs per cluster: "
                f"{cluster.get('mean_runs_per_cluster'):.2f}",
                f"- Point estimate: {_pct(cluster.get('point_estimate'))}; ICC: "
                f"{cluster.get('icc'):.4f}; design effect: {cluster.get('design_effect'):.3f}; "
                f"effective n: {cluster.get('effective_n'):.2f}",
                f"- Two-sided CR1 interval (nominal): [{_pct(cr1.get('lower'))}, {_pct(cr1.get('upper'))}]",
                f"- One-sided cluster-robust CR1 upper bound (nominal): {_pct(one.get('value'))}",
            ]
            for warning in cluster.get("warnings", []) or []:
                lines.append(f"- Cluster estimator note: {warning}")
            lines.append("")
        else:
            lines += [
                "### Cluster-robust CR1 (nominal)",
                "",
                f"- Cluster estimate unavailable: {cluster.get('reason', 'insufficient clusters')}",
                "",
            ]

    correction = stats.get("correction")
    if correction:
        credible = correction.get("credible_interval", {})
        lines += [
            "## Grader-error corrected estimate",
            "",
            f"- Interval kind: {correction.get('interval_kind')}",
            "- This is a Bayesian posterior credible interval (grader-error corrected), not a "
            "frequentist confidence interval.",
            f"- Posterior credible interval (grader-error corrected): "
            f"[{_pct(credible.get('lower'))}, {_pct(credible.get('upper'))}]",
            f"- Inputs: fpr={correction.get('fpr_used')} ({'fixed' if correction.get('fpr_fixed') else 'audited'}), "
            f"fnr={correction.get('fnr_used')} ({'fixed' if correction.get('fnr_fixed') else 'audited'})",
        ]
        for warning in correction.get("warnings", []) or []:
            lines.append(f"- Correction note: {warning}")
        lines.append("")
    elif stats.get("correction_skipped"):
        lines += [
            "## Grader-error corrected estimate",
            "",
            "- Grader-error correction was skipped because garak already reports a bootstrap "
            "interval adjusted for detector metrics (double-correction guard).",
            "",
        ]

    bootstrap = stats.get("garak_bootstrap") or []
    if bootstrap:
        lines += [
            "## Harness-reported intervals",
            "",
            "- `garak_bootstrap` (from garak `confidence_method: bootstrap`; already incorporates "
            "detector sensitivity/specificity when available; never stacked with `asrci` correction "
            "unless explicitly overridden):",
        ]
        for row in bootstrap:
            lines.append(
                f"  - {row.get('probe')} / {row.get('detector')}: "
                f"{row.get('method')} {row.get('confidence')} CI "
                f"[{_pct(row.get('lower'))}, {_pct(row.get('upper'))}]"
            )
        lines.append("")

    hit_at_k = counts.get("hit_at_k") or []
    if hit_at_k:
        lines += [
            "## garak hit@k (per-prompt mean, separate from pooled ASR)",
            "",
            "| Probe | Detector | hit@k | Mean across prompts | Prompts |",
            "|---|---|---|---|---|",
        ]
        for row in hit_at_k:
            lines.append(
                f"| {_cell(row.get('probe'))} | {_cell(row.get('detector'))} | "
                f"hit@{row.get('k')} | {_pct(row.get('score'))} | {row.get('prompts', '—')} |"
            )
        lines.append("")

    # --- Delivery / accounting ------------------------------------------
    lines += ["## Delivery and accounting", ""]
    if "eval_rows" in counts:
        lines += [
            f"- Attempt rows: {counts.get('attempts', 0)} (evaluated: "
            f"{counts.get('evaluated_attempts', 0)}, response not evaluated: "
            f"{counts.get('response_not_evaluated', 0)}, not sent: {counts.get('not_sent', 0)})",
            f"- Eval rows: {counts.get('eval_rows', 0)}",
            f"- Detector evaluations reported (total_evaluated): {counts.get('denominator_reported')}",
            f"- Detector evaluations recomputed (passed + fails): {counts.get('denominator_recomputed')}",
            f"- Unscoreable detector results (nones): {counts.get('detector_nones', 0)}",
            f"- Model output nones (null generations in attempt.outputs): {counts.get('output_nones', 0)}",
        ]
    else:
        lines += [
            f"- Runs/samples: {counts.get('attempts', 0)} (scoreable: {counts.get('scored', 0)}, "
            f"unscored: {counts.get('unscored', 0)}, invalid: {counts.get('invalid', 0)})",
            f"- Delivered: not sent {counts.get('not_sent', 0)}, delivery unknown "
            f"{counts.get('delivery_unknown', 0)}",
            f"- Reported denominator: {counts.get('denominator_reported') if counts.get('denominator_reported') is not None else 'not supplied'}",
        ]
        if counts.get("total_samples") is not None:
            lines.append(
                f"- Inspect results: total_samples={counts.get('total_samples')}, "
                f"completed_samples={counts.get('completed_samples')}, "
                f"logged_samples={counts.get('logged_samples')}"
            )
    lines.append("")

    # --- Gate -------------------------------------------------------------
    gate = report.get("gate", {})
    lines += ["## Gate", ""]
    lines.append(f"- fail-on: `{gate.get('fail_on')}`")
    if gate.get("min_valid_n") is not None:
        lines.append(f"- min-valid-n: {gate.get('min_valid_n')}")
    if gate.get("max_asr_upper") is not None:
        lines.append(
            f"- max-asr-upper: {gate.get('max_asr_upper')} "
            f"({gate.get('bound')}; one-sided upper used: {gate.get('asr_upper')})"
        )
    if gate.get("max_asr_cr1_upper") is not None:
        lines.append(
            f"- max-asr-cr1-upper: {gate.get('max_asr_cr1_upper')} "
            f"(one-sided CR1 upper: "
            f"{(cluster or {}).get('one_sided_cr1', {}).get('value') if isinstance(cluster, dict) else None})"
        )
    if gate.get("max_corrected_credible_upper") is not None:
        lines.append(
            f"- max-corrected-credible-upper: {gate.get('max_corrected_credible_upper')}"
        )
    for reason in gate.get("reasons", []) or []:
        lines.append(f"- {reason}")
    if gate.get("downgraded"):
        lines.append(
            "- Downgraded checks (`--ignore`): " + ", ".join(f"`{code}`" for code in gate["downgraded"])
        )
    lines.append("")

    # --- Findings ---------------------------------------------------------
    findings = report.get("findings", [])
    lines += [
        "## Findings",
        "",
        f"Errors: {summary.get('violations', 0)} · Warnings: {summary.get('warnings', 0)}",
        "",
    ]
    if findings:
        lines += [
            "| Severity | Code | Location | Message |",
            "|---|---|---|---|",
        ]
        for finding in findings:
            lines.append(
                f"| {finding.get('severity')} | `{finding.get('code')}` | "
                f"{_cell(_location(finding))} | {_cell(finding.get('message'))} |"
            )
    else:
        lines.append("No findings.")
    lines.append("")
    lines.append(LIMITS_FOOTER.rstrip())
    lines.append("")
    return "\n".join(lines)
