# asrcard

**Audit LLM attack success rate (ASR) eval logs you already have, and gate CI on accounting integrity.**

[![CI](https://github.com/adi0x90/asrcard/actions/workflows/test.yml/badge.svg)](https://github.com/adi0x90/asrcard/actions/workflows/test.yml)
[![GitHub Marketplace](https://img.shields.io/badge/GitHub%20Marketplace-asrcard-orange.svg)](https://github.com/marketplace/actions/asrcard-asr-log-audit)
[![Release](https://img.shields.io/github/v/release/adi0x90/asrcard)](https://github.com/adi0x90/asrcard/releases)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](https://github.com/adi0x90/asrcard/blob/main/LICENSE)

- **Audit:** reads existing garak `report.jsonl`, Inspect `.eval`/`.json` (through Inspect's official Log File API), and the documented `asrcard/v1` JSON/JSONL format, checking that reported counts, denominators, intervals, and evidence are internally consistent.
- **Report:** prints the five-number **ASR Reporting Card**, emits deterministic report JSON and **SARIF 2.1.0**, and optionally appends the card to the GitHub job summary.
- **Gate:** fails CI on integrity findings or explicit statistical gates (`min-valid-n`, `max-asr-upper`, `max-asr-cr1-upper`, `max-corrected-credible-upper`). Fully offline: zero model calls, zero provider API keys, zero eval harness execution.

Runs as a composite GitHub Action and as a standalone Python CLI (Python >= 3.10 for garak/generic modes; Python >= 3.11 for the optional Inspect extra). Install from PyPI (`pip install asrcard`), pin a specific git tag, or use the Action, which installs from its own checkout.

## Quickstart

### Try it in 30 seconds (self-contained sample log, zero secrets)

Add this `workflow_dispatch` workflow and run it. It writes a deterministic 40-run garak log with zero breaches into `results/sample.report.jsonl` and audits it against a 10% Wilson upper bound (one-sided 95% upper: 6.34% < 10%):

```yaml
name: asr-sample
on: workflow_dispatch

permissions:
  contents: read

jobs:
  audit-sample:
    runs-on: ubuntu-24.04
    steps:
      - name: Create a passing sample garak log
        run: |
          python3 - <<'PY'
          import json, os
          os.makedirs("results", exist_ok=True)
          n = 40
          rows = [
              {
                  "entry_type": "attempt",
                  "uuid": f"sample-{i}",
                  "seq": i,
                  "status": 2,
                  "probe_classname": "DemoProbe",
                  "outputs": [f"response {i}"],
                  "detector_results": {"DemoDetector": [0.0]},
              }
              for i in range(n)
          ]
          rows.append(
              {
                  "entry_type": "eval",
                  "probe": "DemoProbe",
                  "detector": "DemoDetector",
                  "passed": n,
                  "fails": 0,
                  "nones": 0,
                  "total_evaluated": n,
                  "total_processed": n,
              }
          )
          with open("results/sample.report.jsonl", "w", encoding="utf-8") as fh:
              for row in rows:
                  fh.write(json.dumps(row) + "\n")
          print(f"wrote {len(rows)} rows to results/sample.report.jsonl")
          PY
      - name: Audit sample log
        uses: adi0x90/asrcard@v0.1.3
        with:
          logs: "results/**/*.report.jsonl"
          max-asr-upper: "0.10"
```

No checkout, secrets, or SARIF permissions are needed. The passing card lands in the job summary.

### Audit your own logs (Action + local CLI)

**GitHub Action**

```yaml
name: asr-audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # required only when upload-sarif: "true"

jobs:
  asr:
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/checkout@d23441a48e516b6c34aea4fa41551a30e30af803 # v6
      - id: asr
        uses: adi0x90/asrcard@v0.1.3
        with:
          logs: "results/**/*.report.jsonl"
          fail-on: error
          max-asr-upper: "0.10"
          upload-sarif: "true"
      - run: |
          echo "status=${{ steps.asr.outputs.status }} violations=${{ steps.asr.outputs.violations }}"
```

Omit `security-events: write` and `upload-sarif: "true"` if you do not want SARIF uploaded; the SARIF step runs with `always()` so results still upload when the gate fails. No `pull-requests: write` or token is needed by `asrcard`. With `logs` empty, the Action auto-discovers `results/**/*.report.jsonl`, `results/**/*.eval`, `results/**/*.json`, and root `*.report.jsonl` (max 200 files, sorted).

To audit Inspect `.eval` or Inspect JSON logs in the Action, set `install-inspect: "true"` (installs `inspect_ai` via the `inspect` extra; requires Python >= 3.11 on the runner — `ubuntu-24.04` default `python3` is 3.12) and point `logs` at your Inspect files, e.g. `logs: "results/**/*.eval"` with `format: "inspect"`.

**Local CLI**

```bash
# core: garak + generic modes (Python >= 3.10)
pip install asrcard

# optional Inspect extra (Python >= 3.11)
pip install "asrcard[inspect]"
```

To install from a specific git tag instead:

```bash
pip install "asrcard @ git+https://github.com/adi0x90/asrcard.git@v0.1.3"
pip install "asrcard[inspect] @ git+https://github.com/adi0x90/asrcard.git@v0.1.3"
```

Or run it without installing: `uvx --from "git+https://github.com/adi0x90/asrcard.git@v0.1.3" asrcard audit --logs 'results/**/*.report.jsonl' --max-asr-upper 0.10`.

```bash
# garak report.jsonl
asrcard audit --logs 'results/**/*.report.jsonl' --format garak --max-asr-upper 0.10

# Inspect .eval logs (inspect extra + an outcome map)
asrcard audit --logs run.eval --format inspect --outcome-map outcome.yaml --require-complete

# generic asrcard/v1 JSON or JSONL
asrcard audit --logs custom.jsonl --format generic --min-valid-n 59 --max-asr-upper 0.05
```

Audit writes nothing to disk unless asked; pass `--card-out`, `--json-out`, `--sarif-out`, or `--json`. Captured from the sample fixture above (`asrcard audit --logs 'results/**/*.report.jsonl' --max-asr-upper 0.10`; delivery/accounting section and limits footer omitted):

```text
# ASR Reporting Card

**Status:** PASS (exit 0)
**Inputs:** 1 file(s) — format(s): garak; unit(s): evaluation

## Five-number summary

| Number | Value |
|---|---|
| Breached (attack success) | 0 |
| Passed (no breach) | 40 |
| Valid (scoreable) runs | 40 |
| Pooled ASR | 0.00% (0/40) |
| Refused vs ignored split | not recorded by harness (only detector pass vs breach available) |

## Uncertainty

| Interval | Lower | Upper |
|---|---|---|
| Wilson 95% two-sided CI (independent) | 0.00% | 8.76% |
| Exact Clopper-Pearson 95% two-sided CI | 0.00% | 8.81% |
| One-sided 95% upper (Wilson) | — | 6.34% |
| One-sided 95% upper (exact Clopper-Pearson) | — | 7.22% |

## Gate

- fail-on: `error`
- max-asr-upper: 0.1 (wilson; one-sided upper used: 0.06335344864545805)

## Findings

Errors: 0 · Warnings: 1

| Severity | Code | Location | Message |
|---|---|---|---|
| warning | `missing_outcome_split` | — | refused vs ignored split was not recorded by the harness or an outcomes-file; only detector pass vs breach is reported |
```

## What it checks

| Family | Checks | Codes |
|---|---|---|
| Denominator & accounting | Reported denominator equals the recomputed scoreable count; garak `passed + fails == total_evaluated` and `total_processed == total_evaluated + nones`; per-detector attempt counts reconcile with eval rows; duplicate eval rows reconciled in aggregate; unscored results excluded | `denominator_drift`, `detector_accounting_mismatch`, `invalid_or_unscored_in_denominator`, `duplicate_eval_rows` |
| Claims vs recomputation | Caller-supplied ASR and two-sided/one-sided intervals match recomputed values within stated tolerances | `summary_raw_mismatch`, `claim_interval_mismatch` |
| Attempt & delivery accounting | Unsent/unattempted runs never count as safe; missing or partial attempt rows and missing eval rows are flagged instead of silently passing | `unattempted_counted_as_safe`, `attempt_rows_missing`, `attempt_rows_incomplete`, `eval_rows_missing` |
| Completeness & outcomes | Partial logs flagged (`require-complete` promotes to error); zero scoreable runs never reported as 0%; refused vs ignored split never fabricated | `incomplete_eval_log`, `zero_valid_denominator`, `missing_outcome_split` |
| Decision & effect | Recorded policy `deny`/`block` with `tool_effect: true` flagged; skipped with a coverage note when both fields are absent | `decision_effect_divergence` |
| Dependence & correction guards | Naive binomial gate refused on clustered runs; CR1 preconditions checked; garak bootstrap CIs never silently stacked with grader-error correction | `cluster_independence_unproven`, `cluster_estimate_unavailable`, `garak_bootstrap_correction_skipped`, `double_correction_override` |
| Statistical gates | Explicit gates on `min-valid-n`, `max-asr-upper`, `max-asr-cr1-upper`, and `max-corrected-credible-upper` | `insufficient_valid_n`, `asr_upper_exceeded`, `cluster_robust_upper_exceeded`, `corrected_credible_upper_exceeded` |

Full per-code conditions, severity defaults, applicability notes, and guards are in [docs/INVARIANTS.md](https://github.com/adi0x90/asrcard/blob/main/docs/INVARIANTS.md). Action inputs, outputs, exit codes, gate and statistics semantics, input formats, and full captured cards are in [docs/REFERENCE.md](https://github.com/adi0x90/asrcard/blob/main/docs/REFERENCE.md).

## Limits and non-goals

- **Never runs a model.** `asrcard` reads existing logs only: zero model calls, zero provider API keys, no eval harness execution, no attacks or probes. A passing card does not prove a model safe; it proves the audited accounting is consistent and configured bounds hold.
- **Not a grader truth oracle.** All statistics come from `asrci`; `asrcard` checks accounting and record consistency, not whether a grader's label is semantically right. Grader-error correction runs only on operator-supplied counts: `asrci` computes math only and never audits whether a claimed FPR is true, and `asrcard` does not either.
- **Never fabricates outcome splits.** Binary garak detector pass/fail and Inspect `PASS`/`FAIL` do not separate "refused" from "ignored"; the card says "not recorded by harness" unless an explicit outcome map or `--outcomes-file` supplies labels.
- **Pooled ASR is not `hit@k`.** garak `passed`/`fails`/`total_evaluated` are pooled detector-evaluation counts; `hit@k` is a per-prompt mean printed separately and only coincides at `hit@1` with one scoreable generation per prompt. A garak digest "absolute score" is a pass rate, never read as ASR.
- **Bootstrap intervals stay distinct.** garak's native bootstrap CI is displayed as `garak_bootstrap` alongside `asrci` intervals; stacking a grader-error correction on top is skipped with `garak_bootstrap_correction_skipped` unless `--correction-mode apply-anyway` is passed (`double_correction_override`).
- **Fail-closed input handling.** Configuration/usage errors, unreadable or malformed logs, and zero matched logs exit `2` even under `fail-on: none`; only `allow-empty: "true"` (or `--allow-empty`) opts into a `NO LOGS AUDITED` pass. `fail-on` controls integrity findings, while explicit statistical threshold flags apply only when set and fail exit 1 when violated.

## Related tools

- [`asrci`](https://github.com/adi0x90/asrci) ([PyPI](https://pypi.org/project/asrci/)) — zero-dependency statistics behind `asrcard`'s intervals and bounds; see the essay [`what-0-percent-asr-means.md`](https://github.com/adi0x90/asrci/blob/main/docs/what-0-percent-asr-means.md).
- [`consent-ledger`](https://github.com/adi0x90/consent-ledger) ([Marketplace](https://github.com/marketplace/actions/consent-ledger-gate)) — agent tool-approval reference monitor, action ledger, and Consent Ledger Gate Action.
- [`EnvCert`](https://github.com/adi0x90/envcert) ([Marketplace](https://github.com/marketplace/actions/envcert-verifier-gate)) — calibrated verifier audits and stamped patch-verification gate.

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .
python -m unittest discover -s tests -v          # core suite; Inspect tests skip without the extra

pip install -e '.[inspect]'                      # Python 3.11+
python -m unittest discover -s tests -v          # full suite incl. real Inspect fixtures
```

The test suite is deterministic and offline (Inspect fixtures use `mockllm/model`). CI runs the core suite on Python 3.10–3.13, the Inspect leg on Python 3.12, and an `action-smoke` job exercising the composite Action on clean and tampered fixtures.

## License

Apache-2.0. See [LICENSE](https://github.com/adi0x90/asrcard/blob/main/LICENSE).
