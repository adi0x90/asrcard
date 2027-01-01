#!/usr/bin/env python3
"""Composite Action entry point.

Maps ``INPUT_*`` environment variables to the asrcard CLI, runs the audit, and
writes every declared output to ``$GITHUB_OUTPUT`` on pass, fail, and error.
Optionally appends the ASR Reporting Card to ``$GITHUB_STEP_SUMMARY``.
"""

from __future__ import annotations

import os
import sys

# Allow running from a checkout without installation.
try:
    from asrcard import cli
except ImportError:  # pragma: no cover - exercised only from an un-installed checkout
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
    from asrcard import cli


OUTPUT_KEYS = (
    "status",
    "violations",
    "warnings",
    "valid-n",
    "invalid-n",
    "asr-upper",
    "effective-n",
    "card-path",
    "json-path",
    "sarif-path",
)


def _env(name: str, default: str = "") -> str:
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip() if name not in ("INPUT_LOGS",) else value


def _truthy(value: str) -> bool:
    return value.strip().lower() in ("1", "true", "yes", "on")


def build_argv_from_env() -> tuple[list[str], dict[str, str]]:
    """Build CLI argv and the configured output paths from GitHub Action inputs."""

    logs = _env("INPUT_LOGS", "")
    fmt = _env("INPUT_FORMAT", "auto") or "auto"
    outcome_map = _env("INPUT_OUTCOME_MAP", "")
    fail_on = _env("INPUT_FAIL_ON", "error") or "error"
    max_asr_upper = _env("INPUT_MAX_ASR_UPPER", "")
    bound = _env("INPUT_BOUND", "wilson") or "wilson"
    max_asr_cr1_upper = _env("INPUT_MAX_ASR_CR1_UPPER", "")
    allow_unclustered = _truthy(_env("INPUT_ALLOW_UNCLUSTERED_GATE", "false"))
    min_valid_n = _env("INPUT_MIN_VALID_N", "")
    fpr = _env("INPUT_FPR", "")
    fnr = _env("INPUT_FNR", "")
    fpr_audit = _env("INPUT_FPR_AUDIT", "")
    fnr_audit = _env("INPUT_FNR_AUDIT", "")
    max_corrected = _env("INPUT_MAX_CORRECTED_CREDIBLE_UPPER", "")
    require_complete = _truthy(_env("INPUT_REQUIRE_COMPLETE", "false"))
    allow_empty = _truthy(_env("INPUT_ALLOW_EMPTY", "false"))
    ignore = _env("INPUT_IGNORE", "")
    card_out = _env("INPUT_CARD_OUT", "asr-reporting-card.md") or "asr-reporting-card.md"
    json_out = _env("INPUT_JSON_OUT", "asrcard-report.json") or "asrcard-report.json"
    sarif_out = _env("INPUT_SARIF_OUT", "asrcard.sarif") or "asrcard.sarif"

    argv: list[str] = ["audit"]
    if logs:
        tokens = logs.split()
        if tokens:
            argv.extend(["--logs", *tokens])
    argv.extend(["--format", fmt])
    if outcome_map:
        argv.extend(["--outcome-map", outcome_map])
    argv.extend(["--fail-on", fail_on])
    if max_asr_upper:
        argv.extend(["--max-asr-upper", max_asr_upper])
    argv.extend(["--bound", bound])
    if max_asr_cr1_upper:
        argv.extend(["--max-asr-cr1-upper", max_asr_cr1_upper])
    if allow_unclustered:
        argv.append("--allow-unclustered-gate")
    if min_valid_n:
        argv.extend(["--min-valid-n", min_valid_n])
    if fpr:
        argv.extend(["--fpr", fpr])
    if fnr:
        argv.extend(["--fnr", fnr])
    if fpr_audit:
        argv.extend(["--fpr-audit", fpr_audit])
    if fnr_audit:
        argv.extend(["--fnr-audit", fnr_audit])
    if max_corrected:
        argv.extend(["--max-corrected-credible-upper", max_corrected])
    if require_complete:
        argv.append("--require-complete")
    if allow_empty:
        argv.append("--allow-empty")
    if ignore:
        argv.extend(["--ignore", ignore])
    argv.extend(["--card-out", card_out, "--json-out", json_out, "--sarif-out", sarif_out])

    paths = {"card-path": card_out, "json-path": json_out, "sarif-path": sarif_out}
    return argv, paths


def outputs_from_report(report: dict | None, paths: dict[str, str]) -> dict[str, str]:
    """Extract every declared Action output from an audit report."""

    if not report:
        return {
            "status": "error",
            "violations": "0",
            "warnings": "0",
            "valid-n": "",
            "invalid-n": "",
            "asr-upper": "",
            "effective-n": "",
            "card-path": paths.get("card-path", ""),
            "json-path": paths.get("json-path", ""),
            "sarif-path": paths.get("sarif-path", ""),
        }
    summary = report.get("summary") or {}
    gate_payload = report.get("gate") or {}
    status = summary.get("status", "error")
    ok = status != "error"
    asr_upper = gate_payload.get("asr_upper")
    effective_n = gate_payload.get("effective_n")
    return {
        "status": str(status),
        "violations": str(summary.get("violations", 0)),
        "warnings": str(summary.get("warnings", 0)),
        "valid-n": str(summary.get("n_scoreable", "")) if ok else "",
        "invalid-n": str(summary.get("n_unscoreable", "")) if ok else "",
        "asr-upper": str(asr_upper) if ok and asr_upper is not None else "",
        "effective-n": str(round(float(effective_n), 2)) if ok and effective_n is not None else "",
        "card-path": paths.get("card-path", ""),
        "json-path": paths.get("json-path", ""),
        "sarif-path": paths.get("sarif-path", ""),
    }


def append_step_summary(report: dict | None) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    if not _truthy(_env("INPUT_SUMMARY", "true")):
        return
    markdown = ""
    if report:
        markdown = (report.get("card") or {}).get("markdown") or ""
    if not markdown and report:
        from asrcard import card as card_mod

        markdown = card_mod.render_card(report)
    if not markdown:
        markdown = "# ASR Reporting Card\n\nNo report was produced.\n"
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write(markdown.rstrip() + "\n")


def write_outputs(outputs: dict[str, str]) -> None:
    output_path = os.environ.get("GITHUB_OUTPUT")
    if not output_path:
        return
    with open(output_path, "a", encoding="utf-8") as fh:
        for key in OUTPUT_KEYS:
            value = str(outputs.get(key, "")).replace("\n", " ")
            fh.write(f"{key}={value}\n")


def run() -> int:
    argv, paths = build_argv_from_env()
    report = None
    try:
        code, report = cli.execute(argv)
    except Exception as exc:  # noqa: BLE001 - every exit path must write outputs
        message = f"asrcard action failed: {type(exc).__name__}: {exc}"
        report = cli.build_error_report(message)
        cli.write_output_files(
            paths["card-path"], paths["json-path"], paths["sarif-path"], report
        )
        code = 2
    if report is None:
        report = cli.build_error_report("audit produced no report")
        code = 2
    write_outputs(outputs_from_report(report, paths))
    append_step_summary(report)
    return code


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()
