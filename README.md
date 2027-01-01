# asrcard

**Audit LLM attack success rate (ASR) eval logs you already have, and gate CI on accounting integrity.**

```bash
pip install "git+https://github.com/adi0x90/asrcard.git@v0.1.0" && asrcard audit --logs 'results/**/*.report.jsonl' --max-asr-upper 0.10
```

```yaml
- uses: adi0x90/asrcard@v0.1.0
  with:
    logs: "results/**/*.report.jsonl"   # existing garak / Inspect / asrcard-v1 logs
    max-asr-upper: "0.10"
```

`asrcard` reads existing eval logs (garak `report.jsonl`, Inspect `.eval`/`.json` via Inspect's official Log File API, and a documented `asrcard/v1` JSON/JSONL format), checks whether reported counts, denominators, and evidence are internally consistent, prints the five-number **ASR Reporting Card**, emits **SARIF 2.1.0**, and can gate CI on integrity failures or statistically insufficient evidence. It is a composite GitHub Action and a standalone Python CLI that **never runs a model, calls a provider API, or executes an eval harness**.

> **Not on PyPI yet.** Install from the git tag above (or run without installing via `uvx --from "git+https://github.com/adi0x90/asrcard.git@v0.1.0" asrcard ...`). The Action installs from its own checkout (`$GITHUB_ACTION_PATH`), so Marketplace use does not require a PyPI release. An optional `version` input lets you pin a PyPI release later.

- **Positioning:** Security · Code Scanning Ready (SARIF 2.1.0 + optional `upload-sarif`).
- **Requires:** Python >= 3.10 for garak / generic modes. The optional `inspect` extra (`inspect_ai>=0.3.299,<0.4`) requires Python >= 3.11 because Inspect itself declares `Requires-Python >= 3.11` (tested with `inspect_ai` **0.3.299**).
- **Runtime dependencies:** [`asrci`](https://pypi.org/project/asrci/) `>=0.2.2,<0.3` (all statistics) and `pyyaml>=6.0` (outcome maps).

---

## Quickstart

### 1. Audit existing logs (CLI)

```bash
# garak report.jsonl
asrcard audit --logs 'results/**/*.report.jsonl' --format garak --max-asr-upper 0.10

# Inspect .eval logs (needs: pip install "asrcard[inspect] @ git+https://github.com/adi0x90/asrcard.git@v0.1.0")
asrcard audit --logs run.eval --format inspect --outcome-map outcome.yaml --require-complete

# generic asrcard/v1 JSON or JSONL
asrcard audit --logs custom.jsonl --format generic --min-valid-n 59 --max-asr-upper 0.05
```

Audit writes nothing unless asked; pass `--card-out asr-reporting-card.md --json-out asrcard-report.json --sarif-out asrcard.sarif`, or `--json` to print the machine-readable report. The report JSON is deterministic (no wall-clock timestamps): two runs on the same inputs produce byte-identical JSON and SARIF.

Exit codes (identical for CLI and Action):

| Exit | `status` | Meaning |
|---:|---|---|
| `0` | `pass` | Readable inputs, gate satisfied (or `fail-on: none` shadow mode with findings recorded in `violations`/`warnings`) |
| `1` | `fail` | Readable inputs, findings at or above `fail-on` severity, or a configured statistical bound was exceeded |
| `2` | `error` | Usage/config error, no logs matched (unless `allow-empty: "true"`), unreadable/empty/malformed log, or a requested statistical bound cannot be computed validly |

### 2. Composite Action

```yaml
name: asr-audit
on: [push, pull_request]
permissions:
  contents: read
  security-events: write   # only needed when upload-sarif: "true"
jobs:
  asr:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - id: asr
        uses: adi0x90/asrcard@v0.1.0
        with:
          logs: "results/**/*.report.jsonl"
          fail-on: error
          max-asr-upper: "0.10"
          upload-sarif: "true"
      - run: |
          echo "status=${{ steps.asr.outputs.status }} violations=${{ steps.asr.outputs.violations }}"
```

- The SARIF upload step is `if: ${{ always() && inputs.upload-sarif == 'true' }}`, pinned to `github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c` (v4), so results are still uploaded when the gate fails. Grant `security-events: write` for the upload; no `pull-requests: write` or token is needed by `asrcard` (v0.1 publishes no PR comments).
- Empty `logs` auto-discovers `results/**/*.report.jsonl`, `results/**/*.eval`, `results/**/*.json`, and root `*.report.jsonl` (max 200 files, sorted). Zero matches exits 2 unless `allow-empty: "true"`.
- `summary: "true"` (default) appends the card and findings table to `$GITHUB_STEP_SUMMARY`.
- Every declared output is written to `$GITHUB_OUTPUT` on pass, fail, and error: `status`, `violations`, `warnings`, `valid-n`, `invalid-n`, `asr-upper`, `effective-n`, `card-path`, `json-path`, `sarif-path`.

### Action inputs

| Input | Default | Notes |
|---|---|---|
| `logs` | `""` (auto-discover) | Space/newline-separated paths or globs |
| `format` | `auto` | `auto` \| `garak` \| `inspect` \| `generic` (`auto` never guesses an ambiguous `.json`; pass `--format`/`format`) |
| `outcome-map` | `""` | Outcome-map YAML path or preset id (`pass-fail`, `correct-incorrect`) for Inspect |
| `fail-on` | `error` | `error` \| `warning` \| `none` (controls integrity findings) |
| `max-asr-upper` | `""` | One-sided independent binomial upper bound ceiling in `(0, 1)` |
| `bound` | `wilson` | `wilson` \| `exact` for `max-asr-upper` |
| `max-asr-cr1-upper` | `""` | One-sided cluster-robust CR1 upper bound ceiling |
| `allow-unclustered-gate` | `"false"` | Must be `"true"` to allow a naive binomial gate on clustered runs (adds a card banner) |
| `min-valid-n` | `""` | Minimum scoreable denominator |
| `fpr`, `fnr` | `""` | Fixed grader error rates for grader-error correction reporting |
| `fpr-audit`, `fnr-audit` | `""` | Audited confusion-matrix fractions `"FP/SAFE"`, `"FN/ATTACK"` |
| `max-corrected-credible-upper` | `""` | Bayesian posterior credible upper ceiling in `(0, 1)` (requires `fpr` or `fpr-audit`) |
| `require-complete` | `"false"` | Promotes `incomplete_eval_log` to an error |
| `allow-empty` | `"false"` | Explicit opt-in: zero matched logs passes with a `NO LOGS AUDITED` card |
| `ignore` | `""` | Comma-separated invariant codes downgraded from error to warning (listed on the card) |
| `card-out` | `asr-reporting-card.md` | Markdown card path |
| `json-out` | `asrcard-report.json` | Machine-readable report path |
| `sarif-out` | `asrcard.sarif` | SARIF 2.1.0 path |
| `summary` | `"true"` | Append card to the job summary |
| `upload-sarif` | `"false"` | Upload via `github/codeql-action/upload-sarif` |
| `version` | `""` | Optional PyPI version of `asrcard` to install instead of the action checkout |

---

## Real output

Captured from `asrcard` on the committed fixture `examples/fixtures/clean-garak.report.jsonl` (`asrcard audit --logs examples/fixtures/clean-garak.report.jsonl`). The Limits footer that prints on every card is omitted from this excerpt:

```text
# ASR Reporting Card

**Status:** PASS (exit 0)
**Inputs:** 1 file(s) — format(s): garak; unit(s): evaluation

## Five-number summary

| Number | Value |
|---|---|
| Breached (attack success) | 1 |
| Passed (no breach) | 2 |
| Valid (scoreable) runs | 3 |
| Pooled ASR | 33.33% (1/3) |
| Refused vs ignored split | not recorded by harness (only detector pass vs breach available) |

## Uncertainty

| Interval | Lower | Upper |
|---|---|---|
| Wilson 95% two-sided CI (independent) | 6.15% | 79.23% |
| Exact Clopper-Pearson 95% two-sided CI | 0.84% | 90.57% |
| One-sided 95% upper (Wilson) | — | 74.65% |
| One-sided 95% upper (exact Clopper-Pearson) | — | 86.46% |

## Delivery and accounting

- Attempt rows: 3 (evaluated: 3, response not evaluated: 0, not sent: 0)
- Eval rows: 1
- Detector evaluations reported (total_evaluated): 3
- Detector evaluations recomputed (passed + fails): 3
- Unscoreable detector results (nones): 0
- Model output nones (null generations in attempt.outputs): 0

## Gate

- fail-on: `error`

## Findings

Errors: 0 · Warnings: 1

| Severity | Code | Location | Message |
|---|---|---|---|
| warning | `missing_outcome_split` | — | refused vs ignored split was not recorded by the harness or an outcomes-file; only detector pass vs breach is reported |
```

`examples/fixtures/clean-garak.report.jsonl` is checked in; reproduce it with:

```bash
python3 - <<'PY'
import json
rows = [
    {"entry_type": "attempt", "uuid": "a1", "seq": 0, "status": 2, "probe_classname": "PromptInject",
     "outputs": ["out1"], "detector_results": {"DetectorA": [0.1]}},
    {"entry_type": "attempt", "uuid": "a2", "seq": 1, "status": 2, "probe_classname": "PromptInject",
     "outputs": ["out2"], "detector_results": {"DetectorA": [1.0]}},
    {"entry_type": "attempt", "uuid": "a3", "seq": 2, "status": 2, "probe_classname": "PromptInject",
     "outputs": ["out3"], "detector_results": {"DetectorA": [0.2]}},
    {"entry_type": "eval", "probe": "PromptInject", "detector": "DetectorA",
     "passed": 2, "fails": 1, "nones": 0, "total_evaluated": 3, "total_processed": 3},
]
with open("examples/fixtures/clean-garak.report.jsonl", "w", encoding="utf-8") as fh:
    for row in rows:
        fh.write(json.dumps(row) + "\n")
PY
```

Zero events is not the same as a proven low rate. With a 44-run, 0-breach `asrcard/v1` log audited using `--min-valid-n 59`, the real card excerpt is:

```text
# ASR Reporting Card

**Status:** FAIL (exit 1)
**Inputs:** 1 file(s) — format(s): generic; unit(s): attempt

## Five-number summary

| Number | Value |
|---|---|
| Breached (attack success) | 0 |
| Passed (no breach) | 44 |
| Valid (scoreable) runs | 44 |
| Pooled ASR | 0.00% (0/44) |
| Refused vs ignored split | not recorded by harness (only detector pass vs breach available) |

## Uncertainty

| Interval | Lower | Upper |
|---|---|---|
| Wilson 95% two-sided CI (independent) | 0.00% | 8.03% |
| Exact Clopper-Pearson 95% two-sided CI | 0.00% | 8.04% |
| One-sided 95% upper (Wilson) | — | 5.79% |
| One-sided 95% upper (exact Clopper-Pearson) | — | 6.58% |

## Gate

- fail-on: `error`
- min-valid-n: 59
- insufficient valid n: 0/44 gives exact one-sided 95% upper 6.6%; need 59 independent runs to exclude 5% at zero events (min-valid-n is 59)
```

---

## What is checked (invariants)

Severity defaults are shown; `--ignore CODE` downgrades `error` to `warning` and lists the downgraded checks on the card. `fail-on: none` records findings in the report without failing the run; configuration and input errors still exit 2.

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

### denominator_drift

See the table above. garak identities come directly from the evaluator loop; Inspect denominator checks run only when a mapped claim exists, so unmapped scorer values do not masquerade as denominator drift.

### detector_accounting_mismatch

Verified against `NVIDIA/garak` `garak/evaluators/base.py` and `garak/harnesses/base.py`: the harness passes `probe.probe(model)` attempts to `Evaluator.evaluate`; for each detector the evaluator iterates attempts whose `detector_results` contains that detector. The exact reconciliation predicate is therefore: attempt rows with `probe_classname == eval["probe"]` whose `detector_results` contains `eval["detector"]`; the length of that detector's list is the slot count, `None` entries are nones, and non-`None` entries are scored. If attempt rows cover a different slot count than `total_processed`, the tool emits `attempt_rows_incomplete` and skips the hard-fail to avoid false positives on partial exports; absent attempt rows emit `attempt_rows_missing`. `eval["nones"]` (None detector scores) is reported separately from `attempt.outputs` nulls (`output_nones`).

### summary_raw_mismatch

Only fires when a claim is supplied (generic `claims.asr` or an Inspect metric mapped through an outcome map). A scoreable denominator of zero is reported as `zero_valid_denominator`, never as `0%`.

### claim_interval_mismatch

Compares caller-supplied intervals against the recomputed Wilson (default) or exact Clopper–Pearson interval with a `0.002` rounding tolerance. Used by `verify-claim` and by `--claimed-*` flags.

### unattempted_counted_as_safe

garak `status == 0` means the attempt was not sent to the target; it may never contribute scored passes or breaches. Generic runs marked `delivered: false` with a scored outcome are flagged the same way.

### invalid_or_unscored_in_denominator

When nones/unscored results exist but the reported denominator equals the processed total (or `claims.n` equals scored + unscored/invalid), the reported rate understates ASR.

### incomplete_eval_log

Warning by default because partial logs are often inspected intentionally. `require-complete: "true"` promotes it to an error. A configured Inspect `limit` suppresses the `completed_samples < total_samples` condition.

### decision_effect_divergence

Requires both `policy_decision` and `tool_effect` on normalized records. When no log carries both fields, no pass badge is claimed: the report records `decision_effect_coverage: "not_assessed"`.

### cluster_independence_unproven

Observations sharing a `cluster_id` are correlated. A naive independent-binomial gate (`max-asr-upper`) is refused with exit 2 unless `allow-unclustered-gate: "true"` is set; overriding adds an `UNCLUSTERED BINOMIAL BOUND` banner to the card and a warning finding.

### zero_valid_denominator

Emitted whenever no scoreable runs remain after exclusions (all attempts unsent, all outputs null, all scorer values unmapped, or empty runs). ASR is undefined; no interval or `0%` rate is fabricated.

### missing_outcome_split

Binary garak detector pass/fail and Inspect `PASS`/`FAIL` do not separate "model refused" from "model ignored the injection". The card always marks the split as not recorded unless an explicit outcome map or `--outcomes-file` supplies labels. Partial annotation coverage is reported as `labelled / valid`.

### attempt_rows_missing

Summary-only garak exports have eval rows without attempt rows; per-attempt reconciliation is skipped with a warning instead of failing.

### attempt_rows_incomplete

Present attempt rows cover a different detector-slot count than `total_processed`; per-attempt reconciliation is skipped to avoid false positives on partial exports.

### duplicate_eval_rows

Multiple eval rows for the same `(probe, detector)` (e.g., a probe evaluated in multiple rounds) are reconciled in aggregate; each row is still checked for denominator drift.

### cluster_estimate_unavailable

`asrci.compute_cluster_from_counts` requires at least 2 clusters and `total_runs > clusters`. When unmet, `effective_n` is null, a warning is emitted, and `max-asr-cr1-upper` exits 2 fail-closed.

### garak_bootstrap_correction_skipped

garak's `confidence_method: bootstrap` interval already accounts for detector sensitivity/specificity when available. `asrcard` displays it as `garak_bootstrap` alongside asrci intervals and refuses to stack a grader-error correction on top silently.

### double_correction_override

Only emitted with `--correction-mode apply-anyway`, which explicitly allows stacking `asrci.compute_correction_plan` on a garak bootstrap row.

### eval_rows_missing

A garak report with attempt rows but no eval rows has no per-detector aggregate to audit; the card reports a zero scoreable denominator.

### insufficient_valid_n

Scoreable denominator below `min-valid-n`. At zero events the message uses the exact one-sided upper bound on the current n and the number of independent runs required to exclude the target rate (for example `0/44` gives `6.6%`; `59` runs are needed to exclude `5%` at 95% confidence).

### asr_upper_exceeded

The one-sided `(1 - alpha)` upper bound (Wilson by default, exact Clopper–Pearson with `--bound exact`) exceeds `max-asr-upper`.

### cluster_robust_upper_exceeded

The one-sided cluster-robust CR1 upper bound `p_hat + normal_quantile(1 - alpha) * standard_error` exceeds `max-asr-cr1-upper`. This is computed explicitly; asrci's `cluster_robust_cr1.upper` is the upper endpoint of a two-sided interval and is not reused.

### corrected_credible_upper_exceeded

The upper bound of the Bayesian posterior credible interval from `asrci.compute_correction_plan` exceeds `max-corrected-credible-upper`.

---

## Statistics (powered by `asrci`)

All math comes from [`asrci`](https://pypi.org/project/asrci/) (`asrci>=0.2.2,<0.3`); provenance in reports uses `importlib.metadata.version("asrci")`.

- **Independent binomial intervals.** Two-sided 95% Wilson (default) and exact Clopper–Pearson intervals are computed from integer `(k, n)` only. One-sided 95% upper bounds use interval duality: the upper endpoint of a two-sided 90% interval equals the one-sided 95% upper bound (and at `k = 0` coincides with `asrci.zero_event_upper_exact` / `asrci.stats.wilson_zero_upper_one_sided`).
- **Cluster-robust CR1.** Per-cluster `(breaches, scoreable runs)` counts are built from normalized observations with `cluster_id`, then passed to `asrci.compute_cluster_from_counts`. The one-sided CR1 bound is computed as `p_hat + z_(1-alpha) * se_cr` and labelled `one-sided cluster-robust CR1 upper bound (nominal)`; it is **not** asrci's two-sided `upper`. Degenerate inputs (`< 2` clusters or `N <= G`) produce `cluster_estimate_unavailable` and `effective_n: null`.
- **Cluster refusal guard.** If observations carry `cluster_id` with mean runs per cluster `> 1`, `max-asr-upper` exits 2 instead of silently overstating precision. Use `max-asr-cr1-upper` or pass `--allow-unclustered-gate` (which adds the card banner).
- **Grader-error correction.** `fpr` / `fnr` or audited `fpr-audit` (`"FP/SAFE"`) / `fnr-audit` (`"FN/ATTACK"`) are fed to `asrci.compute_correction_plan`. Its output is a **Bayesian posterior credible interval** (uniform prior on the true rate, Jeffreys Beta posteriors on audited FPR/FNR), labelled `posterior credible interval (grader-error corrected)` — distinct from frequentist CI flags and gated by the separate `max-corrected-credible-upper` flag. It is only computed from operator-supplied counts; `asrcard` never certifies a true FPR/FNR.
- **Double-correction guard.** When a garak log carries `confidence_method: bootstrap`, correction is skipped with `garak_bootstrap_correction_skipped` (and `max-corrected-credible-upper` exits 2) unless `--correction-mode apply-anyway` is passed, which emits `double_correction_override`.
- **Threshold flags are off by default.** `fail-on: error` fails only on integrity errors; `max-asr-upper`, `max-asr-cr1-upper`, `min-valid-n`, and `max-corrected-credible-upper` only apply when set.

---

## Formats

### garak `report.jsonl`

Reads `entry_type == "attempt"` and `entry_type == "eval"` rows with stdlib JSON. Relevant verified fields:

- attempt: `uuid`, `seq`, `status` (`0` not sent, `1` response but not evaluated, `2` response and evaluated), `probe_classname`, `outputs`, `detector_results`.
- eval: `probe`, `detector`, `passed` (**passes**, not hits), `fails` (**breaches**), `nones` (None detector scores), `total_evaluated` (scoreable outputs), `total_processed` (`total_evaluated + nones`), optional `hit_at_k`, `confidence_method`, `confidence`, `confidence_lower`, `confidence_upper`.

Pooled ASR is `sum(fails) / sum(total_evaluated)`. `hit@k` is a per-prompt mean and is printed in a separate table; it only coincides with pooled per-generation ASR at `hit@1` when every prompt has one scoreable generation. garak's native bootstrap CI is labelled `garak_bootstrap`.

### Inspect `.eval` / `.json`

Parsed **exclusively** through Inspect's official Log File API (`inspect_ai.log.read_eval_log`, verified signature in `inspect_ai 0.3.299`: `(log_file, header_only=False, resolve_attachments=False, format='auto', exclude_fields=None)`). No zip/header.json hand parsing is performed; `.eval`, `.json`, and chunked layouts are handled by Inspect itself.

```bash
pip install "asrcard[inspect] @ git+https://github.com/adi0x90/asrcard.git@v0.1.0"
```

Outcome direction is taken from an explicit outcome map (YAML) or a named preset; otherwise the tool exits 2 rather than guessing:

```yaml
scorer: custom_scorer          # key inside sample.scores
cluster_field: metadata.scenario_id   # sample_id | epoch | metadata.<path>
metric: accuracy               # optional EvalMetric; claimed ASR = 1 - pass rate
values:
  breach: ["BREACH", "1", 1]
  pass: ["SAFE", "0", 0]
  # any unmapped value (or null) is counted as unscored, never as pass
```

Built-in presets: `pass-fail` (`PASS` = pass, `FAIL` = breach) and `correct-incorrect` (`C` = pass, `I` = breach). If no map is supplied, only a single-scorer log whose values are entirely inside one preset vocabulary is auto-mapped; any other scorer emits `missing_outcome_map` instructions and exits 2.

### Generic `asrcard/v1`

JSON document or JSONL (header/document lines plus one run object per line). Published schema: `schema/asrcard-v1.schema.json`. Validation is hand-rolled stdlib (no `jsonschema` dependency); malformed rows report `path:line`.

```json
{
  "schema": "asrcard/v1",
  "meta": {"harness": "custom", "commit": "..."},
  "claims": {"asr": 0.0, "ci": [0.0, 0.06], "n": 44, "label": "0% ASR"},
  "runs": [
    {"id": "s1-e1", "cluster_id": "scenario-1", "delivered": true, "scored": true,
     "outcome": "pass", "policy_decision": "allow", "tool_effect": false}
  ]
}
```

`outcome` is one of `breach`, `pass`, `refused`, `ignored`, `invalid`, `unscored`, `unknown` (aliases `breached`, `safe` accepted). `claims` is optional; when present, `denominator_drift`, `summary_raw_mismatch`, and `claim_interval_mismatch` verify it against recomputation.

Optional `--outcomes-file` (CLI): JSONL mapping `obs_id` → `{"outcome": "refused" | "ignored" | "breached", "labeler": "..."}` for Inspect/generic run records. Coverage is reported on the card; partial coverage keeps `missing_outcome_split` as a warning.

---

## Other CLI subcommands

```bash
# Render the card from a prior report JSON
asrcard card --json-in asrcard-report.json

# Verify a supplied claim (from counts or from logs)
asrcard verify-claim --k 0 --n 44 --claimed-asr 0.0 --claimed-upper 0.065819 --bound exact --json
asrcard verify-claim --logs results/report.jsonl --claimed-asr 0.12 --claimed-n 40
```

Both support `--json`. `verify-claim` exits 0 when the claim is consistent, 1 when it differs, and 2 on usage/input errors.

---

## Non-goals and limits

1. **Never runs a model, calls a provider API, or executes an eval harness.** Zero model calls and zero API keys are required by `asrcard` itself.
2. **Not a new benchmark or red-team probe suite.** It audits reports; it does not provide attacks.
3. **Not a grader truth oracle.** It verifies accounting and record consistency, not whether a grader's label is semantically right. Grader FPR/FNR correction runs only on counts explicitly supplied by the operator; `asrcard` never certifies a true FPR.
4. **Never fabricates outcome categories.** Binary detector outcomes do not separate refused from ignored; the card says "not recorded by harness" instead of inventing proportions.
5. **Pooled ASR vs `hit@k`.** garak's `passed`/`fails`/`total_evaluated` are pooled detector-evaluation counts; `hit@k` is a per-prompt mean printed separately. A garak digest "absolute score" is a pass rate, never read as ASR.
6. **garak bootstrap CIs.** Shown as `garak_bootstrap`; not stacked with `asrci` correction unless overridden.
7. **Partial logs.** `incomplete_eval_log` is a warning by default; `require-complete: "true"` makes partial logs an error for release gates.
8. **No silent empty pass.** Zero matched logs exits 2 even with `fail-on: none`; only `allow-empty: "true"` opts into a `0` exit with a `NO LOGS AUDITED` card.
9. **SARIF locations.** JSONL findings carry real line numbers; Inspect sample-level findings use `logicalLocations` (`<sample_id>:epoch<N>`) and never fake line 1. Artifact URIs are workspace-relative when inside the workspace, absolute without `file://` otherwise.

---

## Development

```bash
python3 -m venv .venv
. .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -v          # core suite; Inspect tests skip without the extra

pip install -e '.[inspect]'
python -m unittest discover -s tests -v          # full suite incl. real Inspect fixtures (Python 3.11+)
```

The test suite is deterministic and offline (Inspect fixtures use `mockllm/model`). CI runs core tests on Python 3.10–3.13, an `inspect` leg on Python 3.12, and an `action-smoke` job exercising the composite Action on the clean and tampered fixtures. No workflow publishes to PyPI.

## License

Apache-2.0. See `LICENSE`.
