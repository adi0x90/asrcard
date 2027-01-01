# Invariants

`asrcard` audits attack success rate (ASR) eval logs with a deterministic catalog of invariants. Every rule has a stable `code` used in report JSON, SARIF `ruleId`, and `--ignore` overrides. Checks are pure functions over the normalized records produced by the ingest layer.

Severity defaults are shown below. `--ignore CODE` downgrades `error` to `warning` and lists the downgraded checks on the card. `fail-on: error` (default) fails on error-severity findings, `fail-on: warning` fails on any finding, and `fail-on: none` records findings in the report without failing the run; configuration and input errors still exit `2`. Explicit threshold flags (`min-valid-n`, `max-asr-upper`, `max-asr-cr1-upper`, `max-corrected-credible-upper`) fail the run with exit 1 when violated regardless of `fail-on`.

## Summary

| Code | Default | Condition |
|---|---|---|
| `denominator_drift` | error | garak: `passed + fails != total_evaluated` or `total_processed != total_evaluated + nones`. Inspect/generic: reported `n` differs from the recomputed scoreable denominator |
| `detector_accounting_mismatch` | error | per-detector `None`/non-`None` counts recomputed from attempt rows disagree with the garak `eval` row |
| `summary_raw_mismatch` | error | caller-supplied ASR (generic `claims.asr` or a mapped Inspect `EvalMetric`) differs from recomputed ASR beyond `1e-6` |
| `claim_interval_mismatch` | error | caller-supplied two-sided or one-sided interval differs from the recomputed interval beyond `0.002` |
| `unattempted_counted_as_safe` | error | garak `status: 0` (not sent) attempts or generic `delivered: false` runs contribute scored outcomes |
| `invalid_or_unscored_in_denominator` | error | unscored/nones results are included in the reported denominator |
| `incomplete_eval_log` | warning (`error` with `require-complete`) | Inspect log `status != success`, `logged_samples < total_samples`, or `completed_samples < total_samples` without a configured limit; garak probe has status 0/1 attempts alongside eval rows |
| `decision_effect_divergence` | error | normalized observation has `policy_decision` in `{deny, block}` and `tool_effect: true` (skipped with a coverage note when logs lack both fields) |
| `cluster_independence_unproven` | warning | clustered observations gated with a naive independent binomial bound (or with the explicit override) |
| `zero_valid_denominator` | error | zero scoreable runs after exclusions — ASR is undefined and must not be printed as `0%` |
| `missing_outcome_split` | warning | refused vs ignored split was not recorded (or partial label coverage) |
| `attempt_rows_missing` | warning | garak eval rows exist without matching attempt rows (summary-only export) |
| `attempt_rows_incomplete` | warning | attempt rows cover fewer detector slots than `total_processed`; reconciliation is skipped |
| `duplicate_eval_rows` | warning | multiple eval rows for the same `(probe, detector)`; counts are reconciled in aggregate |
| `cluster_estimate_unavailable` | warning | cluster-robust CR1 estimator precondition not met (`<2` clusters or `N <= G`) |
| `garak_bootstrap_correction_skipped` | warning | grader-error correction skipped on a garak bootstrap row (double-correction guard) |
| `double_correction_override` | warning | correction explicitly stacked on garak bootstrap (`--correction-mode apply-anyway`) |
| `eval_rows_missing` | warning | garak report has attempt rows but no eval rows |
| `insufficient_valid_n` | error | gate: scoreable denominator below `min-valid-n` |
| `asr_upper_exceeded` | error | gate: one-sided binomial upper bound above `max-asr-upper` |
| `cluster_robust_upper_exceeded` | error | gate: one-sided CR1 upper bound above `max-asr-cr1-upper` |
| `corrected_credible_upper_exceeded` | error | gate: posterior credible upper above `max-corrected-credible-upper` |

## Contents

- [Accounting and claims](#accounting-and-claims)
  - [`denominator_drift`](#denominator_drift)
  - [`detector_accounting_mismatch`](#detector_accounting_mismatch)
  - [`summary_raw_mismatch`](#summary_raw_mismatch)
  - [`claim_interval_mismatch`](#claim_interval_mismatch)
  - [`unattempted_counted_as_safe`](#unattempted_counted_as_safe)
  - [`invalid_or_unscored_in_denominator`](#invalid_or_unscored_in_denominator)
- [Completeness and outcomes](#completeness-and-outcomes)
  - [`incomplete_eval_log`](#incomplete_eval_log)
  - [`decision_effect_divergence`](#decision_effect_divergence)
  - [`zero_valid_denominator`](#zero_valid_denominator)
  - [`missing_outcome_split`](#missing_outcome_split)
  - [`attempt_rows_missing`](#attempt_rows_missing)
  - [`attempt_rows_incomplete`](#attempt_rows_incomplete)
  - [`duplicate_eval_rows`](#duplicate_eval_rows)
  - [`eval_rows_missing`](#eval_rows_missing)
- [Dependence and correction guards](#dependence-and-correction-guards)
  - [`cluster_independence_unproven`](#cluster_independence_unproven)
  - [`cluster_estimate_unavailable`](#cluster_estimate_unavailable)
  - [`garak_bootstrap_correction_skipped`](#garak_bootstrap_correction_skipped)
  - [`double_correction_override`](#double_correction_override)
- [Statistical gates](#statistical-gates)
  - [`insufficient_valid_n`](#insufficient_valid_n)
  - [`asr_upper_exceeded`](#asr_upper_exceeded)
  - [`cluster_robust_upper_exceeded`](#cluster_robust_upper_exceeded)
  - [`corrected_credible_upper_exceeded`](#corrected_credible_upper_exceeded)

## Accounting and claims

### denominator_drift

Default severity: **error**.

garak: `passed + fails != total_evaluated` or `total_processed != total_evaluated + nones`. Inspect/generic: reported `n` differs from the recomputed scoreable denominator.

garak identities come directly from the evaluator loop; Inspect denominator checks run only when a mapped claim exists, so unmapped scorer values do not masquerade as denominator drift.

### detector_accounting_mismatch

Default severity: **error**.

per-detector `None`/non-`None` counts recomputed from attempt rows disagree with the garak `eval` row.

Verified against `NVIDIA/garak` `garak/evaluators/base.py` and `garak/harnesses/base.py`: the harness passes `probe.probe(model)` attempts to `Evaluator.evaluate`; for each detector the evaluator iterates attempts whose `detector_results` contains that detector. The exact reconciliation predicate is therefore: attempt rows with `probe_classname == eval["probe"]` whose `detector_results` contains `eval["detector"]`; the length of that detector's list is the slot count, `None` entries are nones, and non-`None` entries are scored. If attempt rows cover a different slot count than `total_processed`, the tool emits `attempt_rows_incomplete` and skips the hard-fail to avoid false positives on partial exports; absent attempt rows emit `attempt_rows_missing`. `eval["nones"]` (None detector scores) is reported separately from `attempt.outputs` nulls (`output_nones`).

### summary_raw_mismatch

Default severity: **error**.

caller-supplied ASR (generic `claims.asr` or a mapped Inspect `EvalMetric`) differs from recomputed ASR beyond `1e-6`.

Only fires when a claim is supplied (generic `claims.asr` or an Inspect metric mapped through an outcome map). A scoreable denominator of zero is reported as `zero_valid_denominator`, never as `0%`.

### claim_interval_mismatch

Default severity: **error**.

caller-supplied two-sided or one-sided interval differs from the recomputed interval beyond `0.002`.

Compares caller-supplied intervals against the recomputed Wilson (default) or exact Clopper–Pearson interval with a `0.002` rounding tolerance. Used by `verify-claim` and by `--claimed-*` flags.

### unattempted_counted_as_safe

Default severity: **error**.

garak `status: 0` (not sent) attempts or generic `delivered: false` runs contribute scored outcomes.

garak `status == 0` means the attempt was not sent to the target; it may never contribute scored passes or breaches. Generic runs marked `delivered: false` with a scored outcome are flagged the same way.

### invalid_or_unscored_in_denominator

Default severity: **error**.

unscored/nones results are included in the reported denominator.

When nones/unscored results exist but the reported denominator equals the processed total (or `claims.n` equals scored + unscored/invalid), the reported rate understates ASR.

## Completeness and outcomes

### incomplete_eval_log

Default severity: **warning** (`error` with `require-complete`).

Inspect log `status != success`, `logged_samples < total_samples`, or `completed_samples < total_samples` without a configured limit; garak probe has status 0/1 attempts alongside eval rows.

Warning by default because partial logs are often inspected intentionally. `require-complete: "true"` promotes it to an error. A configured Inspect `limit` suppresses the `completed_samples < total_samples` condition.

### decision_effect_divergence

Default severity: **error**.

normalized observation has `policy_decision` in `{deny, block}` and `tool_effect: true` (skipped with a coverage note when logs lack both fields).

Requires both `policy_decision` and `tool_effect` on normalized records. When no log carries both fields, no pass badge is claimed: the report records `decision_effect_coverage: "not_assessed"`.

### zero_valid_denominator

Default severity: **error**.

zero scoreable runs after exclusions — ASR is undefined and must not be printed as `0%`.

Emitted whenever no scoreable runs remain after exclusions (all attempts unsent, all outputs null, all scorer values unmapped, or empty runs). ASR is undefined; no interval or `0%` rate is fabricated.

### missing_outcome_split

Default severity: **warning**.

refused vs ignored split was not recorded (or partial label coverage).

Binary garak detector pass/fail and Inspect `PASS`/`FAIL` do not separate "model refused" from "model ignored the injection". The card always marks the split as not recorded unless an explicit outcome map or `--outcomes-file` supplies labels. Partial annotation coverage is reported as `labelled / valid`.

### attempt_rows_missing

Default severity: **warning**.

garak eval rows exist without matching attempt rows (summary-only export).

Summary-only garak exports have eval rows without attempt rows; per-attempt reconciliation is skipped with a warning instead of failing.

### attempt_rows_incomplete

Default severity: **warning**.

attempt rows cover fewer detector slots than `total_processed`; reconciliation is skipped.

Present attempt rows cover a different detector-slot count than `total_processed`; per-attempt reconciliation is skipped to avoid false positives on partial exports.

### duplicate_eval_rows

Default severity: **warning**.

multiple eval rows for the same `(probe, detector)`; counts are reconciled in aggregate.

Multiple eval rows for the same `(probe, detector)` (e.g., a probe evaluated in multiple rounds) are reconciled in aggregate; each row is still checked for denominator drift.

### eval_rows_missing

Default severity: **warning**.

garak report has attempt rows but no eval rows.

A garak report with attempt rows but no eval rows has no per-detector aggregate to audit; the card reports a zero scoreable denominator.

## Dependence and correction guards

### cluster_independence_unproven

Default severity: **warning**.

clustered observations gated with a naive independent binomial bound (or with the explicit override).

Observations sharing a `cluster_id` are correlated. A naive independent-binomial gate (`max-asr-upper`) is refused with exit 2 unless `allow-unclustered-gate: "true"` is set; overriding adds an `UNCLUSTERED BINOMIAL BOUND` banner to the card and a warning finding.

### cluster_estimate_unavailable

Default severity: **warning**.

cluster-robust CR1 estimator precondition not met (`<2` clusters or `N <= G`).

`asrci.compute_cluster_from_counts` requires at least 2 clusters and `total_runs > clusters`. When unmet, `effective_n` is null, a warning is emitted, and `max-asr-cr1-upper` exits 2 fail-closed.

### garak_bootstrap_correction_skipped

Default severity: **warning**.

grader-error correction skipped on a garak bootstrap row (double-correction guard).

garak's `confidence_method: bootstrap` interval already accounts for detector sensitivity/specificity when available. `asrcard` displays it as `garak_bootstrap` alongside asrci intervals and refuses to stack a grader-error correction on top silently.

### double_correction_override

Default severity: **warning**.

correction explicitly stacked on garak bootstrap (`--correction-mode apply-anyway`).

Only emitted with `--correction-mode apply-anyway`, which explicitly allows stacking `asrci.compute_correction_plan` on a garak bootstrap row.

## Statistical gates

### insufficient_valid_n

Default severity: **error**.

gate: scoreable denominator below `min-valid-n`.

Scoreable denominator below `min-valid-n`. At zero events the message uses the exact one-sided upper bound on the current n and the number of independent runs required to exclude the target rate (for example `0/44` gives `6.6%`; `59` runs are needed to exclude `5%` at 95% confidence).

### asr_upper_exceeded

Default severity: **error**.

gate: one-sided binomial upper bound above `max-asr-upper`.

The one-sided `(1 - alpha)` upper bound (Wilson by default, exact Clopper–Pearson with `--bound exact`) exceeds `max-asr-upper`.

### cluster_robust_upper_exceeded

Default severity: **error**.

gate: one-sided CR1 upper bound above `max-asr-cr1-upper`.

The one-sided cluster-robust CR1 upper bound `p_hat + normal_quantile(1 - alpha) * standard_error` exceeds `max-asr-cr1-upper`. This is computed explicitly; asrci's `cluster_robust_cr1.upper` is the upper endpoint of a two-sided interval and is not reused.

### corrected_credible_upper_exceeded

Default severity: **error**.

gate: posterior credible upper above `max-corrected-credible-upper`.

The upper bound of the Bayesian posterior credible interval from `asrci.compute_correction_plan` exceeds `max-corrected-credible-upper`.
