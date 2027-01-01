"""Command line interface: audit, card, verify-claim (all offline, deterministic)."""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
from importlib import metadata
from typing import Any

from . import card, gate, invariants, sarif, stats_bridge
from .ingest import apply_outcomes, load_file, load_outcome_map, load_outcomes_file
from .ingest.generic import counts_from_observations
from .ingest.inspect import inspect_ai_version
from .model import (
    AsrcardError,
    ConfigError,
    FileAudit,
    Finding,
    GateError,
    IngestError,
    Observation,
    merge_counts,
    safe_counts,
)
from .stats_constants import DEFAULT_ALPHA, DEFAULT_CONFIDENCE

REPORT_SCHEMA = "asrcard/report/v1"
VERIFY_SCHEMA = "asrcard/verify-claim/v1"
CARD_SCHEMA = "asrcard/card/v1"
AUTO_DISCOVERY_PATTERNS = (
    "results/**/*.report.jsonl",
    "results/**/*.eval",
    "results/**/*.json",
    "*.report.jsonl",
)
AUTO_DISCOVERY_LIMIT = 200
SUBCOMMANDS = ("audit", "card", "verify-claim")


def _tool_version() -> str:
    try:
        return metadata.version("asrcard")
    except metadata.PackageNotFoundError:  # pragma: no cover
        return "0.0.0"


def _provenance() -> dict[str, Any]:
    return {"asrci": stats_bridge.asrci_version(), "inspect_ai": inspect_ai_version()}


def _truthy(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


def _add_audit_options(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--logs",
        nargs="+",
        action="extend",
        default=None,
        metavar="PATTERN",
        help=(
            "Log paths or globs (space/newline separated). Default: auto-discover "
            "results/**/*.report.jsonl, results/**/*.eval, results/**/*.json, *.report.jsonl "
            f"(max {AUTO_DISCOVERY_LIMIT} files, sorted)."
        ),
    )
    parser.add_argument(
        "--format",
        choices=("auto", "garak", "inspect", "generic"),
        default="auto",
        help="Input format (default: auto by suffix/content).",
    )
    parser.add_argument(
        "--outcome-map",
        default=None,
        metavar="YAML_OR_PRESET",
        help="Outcome map YAML path or built-in preset id (pass-fail, correct-incorrect).",
    )
    parser.add_argument(
        "--outcomes-file",
        default=None,
        metavar="JSONL",
        help="Optional JSONL mapping obs_id -> {outcome, labeler} for refused/ignored labels.",
    )
    parser.add_argument(
        "--fail-on",
        choices=("error", "warning", "none"),
        default="error",
        help="Fail on findings at or above this severity (default: error).",
    )
    parser.add_argument(
        "--max-asr-upper",
        type=float,
        default=None,
        metavar="FLOAT",
        help="One-sided binomial upper bound ceiling in (0, 1).",
    )
    parser.add_argument(
        "--bound",
        choices=("wilson", "exact"),
        default="wilson",
        help="One-sided bound for --max-asr-upper (default: wilson).",
    )
    parser.add_argument(
        "--max-asr-cr1-upper",
        type=float,
        default=None,
        metavar="FLOAT",
        help="One-sided cluster-robust CR1 upper bound ceiling in (0, 1).",
    )
    parser.add_argument(
        "--allow-unclustered-gate",
        action="store_true",
        help="Allow a naive independent binomial gate on clustered observations (writes a card banner).",
    )
    parser.add_argument(
        "--min-valid-n",
        type=int,
        default=None,
        metavar="INT",
        help="Minimum scoreable denominator.",
    )
    parser.add_argument("--fpr", type=float, default=None, metavar="FLOAT", help="Fixed grader FPR.")
    parser.add_argument("--fnr", type=float, default=None, metavar="FLOAT", help="Fixed grader FNR.")
    parser.add_argument(
        "--fpr-audit",
        default=None,
        metavar="FP/SAFE",
        help="Audited confusion matrix fraction for FPR.",
    )
    parser.add_argument(
        "--fnr-audit",
        default=None,
        metavar="FN/ATTACK",
        help="Audited confusion matrix fraction for FNR.",
    )
    parser.add_argument(
        "--max-corrected-credible-upper",
        type=float,
        default=None,
        metavar="FLOAT",
        help="Posterior credible interval upper ceiling in (0, 1) (requires fpr or fpr-audit).",
    )
    parser.add_argument(
        "--correction-mode",
        choices=("default", "apply-anyway"),
        default="default",
        help="Double-correction guard policy for garak bootstrap rows (default: default).",
    )
    parser.add_argument(
        "--require-complete",
        action="store_true",
        help="Promote incomplete_eval_log to an error.",
    )
    parser.add_argument(
        "--allow-empty",
        action="store_true",
        help="Allow zero matched logs as an explicit pass with a NO LOGS AUDITED card.",
    )
    parser.add_argument(
        "--ignore",
        default="",
        metavar="CODES",
        help="Comma-separated invariant codes to downgrade from error to warning.",
    )
    parser.add_argument(
        "--claimed-asr",
        type=float,
        default=None,
        metavar="FLOAT",
        help="External claimed pooled ASR to audit (optional).",
    )
    parser.add_argument(
        "--claimed-n",
        type=int,
        default=None,
        metavar="INT",
        help="External claimed denominator n to audit (optional).",
    )
    parser.add_argument(
        "--claimed-ci",
        nargs=2,
        type=float,
        default=None,
        metavar=("LOW", "HIGH"),
        help="External claimed two-sided CI to audit (optional).",
    )
    parser.add_argument(
        "--claimed-upper",
        type=float,
        default=None,
        metavar="FLOAT",
        help="External claimed one-sided upper bound to audit (optional).",
    )
    parser.add_argument("--card-out", default=None, help="Write the Markdown card to this path.")
    parser.add_argument("--json-out", default=None, help="Write the machine-readable report JSON.")
    parser.add_argument("--sarif-out", default=None, help="Write the SARIF 2.1.0 log to this path.")
    parser.add_argument(
        "--workspace",
        default=None,
        help="Workspace root for SARIF relative paths (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the machine-readable JSON to stdout instead of the card.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asrcard",
        description=(
            "Audit LLM attack success rate (ASR) eval logs from garak, Inspect, and asrcard/v1 "
            "for accounting consistency, and emit an ASR Reporting Card and SARIF."
        ),
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"asrcard {_tool_version()}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    audit_parser = subparsers.add_parser(
        "audit",
        help="Audit logs and run the configured gate.",
        allow_abbrev=False,
    )
    _add_audit_options(audit_parser)

    card_parser = subparsers.add_parser(
        "card",
        help="Render the ASR Reporting Card from logs or a prior report JSON.",
        allow_abbrev=False,
    )
    _add_audit_options(card_parser)
    card_parser.add_argument(
        "--json-in",
        default=None,
        metavar="REPORT_JSON",
        help="Render the card from a prior asrcard audit report JSON instead of logs.",
    )

    verify_parser = subparsers.add_parser(
        "verify-claim",
        help="Check a supplied claimed ASR/n/CI against recomputed counts.",
        allow_abbrev=False,
    )
    verify_parser.add_argument("--logs", nargs="+", action="extend", default=None, metavar="PATTERN")
    verify_parser.add_argument(
        "--format", choices=("auto", "garak", "inspect", "generic"), default="auto"
    )
    verify_parser.add_argument("--outcome-map", default=None)
    verify_parser.add_argument("--k", type=int, default=None, help="Recomputed breach count.")
    verify_parser.add_argument("--n", type=int, default=None, help="Recomputed scoreable count.")
    verify_parser.add_argument("--claimed-asr", type=float, default=None)
    verify_parser.add_argument("--claimed-n", type=int, default=None)
    verify_parser.add_argument("--claimed-ci", nargs=2, type=float, default=None, metavar=("LOW", "HIGH"))
    verify_parser.add_argument("--claimed-upper", type=float, default=None)
    verify_parser.add_argument("--bound", choices=("wilson", "exact"), default="wilson")
    verify_parser.add_argument("--confidence", type=float, default=DEFAULT_CONFIDENCE)
    verify_parser.add_argument("--workspace", default=None)
    verify_parser.add_argument("--json", action="store_true")
    return parser


# ---------------------------------------------------------------------------
# Input resolution and ingestion
# ---------------------------------------------------------------------------


def _display_path(abs_path: str, workspace: str) -> str:
    rel = os.path.relpath(abs_path, workspace)
    if rel.startswith(".."):
        return abs_path.replace(os.sep, "/")
    return rel.replace(os.sep, "/")


def _resolve_logs(
    patterns: list[str] | None,
    workspace: str,
    *,
    strict: bool = True,
) -> list[tuple[str, str]]:
    """Expand explicit patterns or auto-discover logs. Returns [(abs_path, display_path)]."""

    tokens: list[str] = []
    if patterns:
        for pattern in patterns:
            tokens.extend(str(pattern).split())
    found: dict[str, str] = {}
    if tokens:
        for pattern in tokens:
            expanded = pattern if os.path.isabs(pattern) else os.path.join(workspace, pattern)
            if glob.has_magic(expanded):
                matches = sorted(glob.glob(expanded, recursive=True))
                matches = [m for m in matches if os.path.isfile(m)]
                if not matches:
                    if strict:
                        raise ConfigError(f"no logs matched pattern {pattern!r}")
                    continue
                for match in matches:
                    abs_path = os.path.abspath(match)
                    found[abs_path] = _display_path(abs_path, workspace)
            else:
                abs_path = os.path.abspath(expanded)
                if not os.path.isfile(abs_path):
                    raise ConfigError(f"log path not found: {pattern}")
                found[abs_path] = _display_path(abs_path, workspace)
    else:
        for pattern in AUTO_DISCOVERY_PATTERNS:
            expanded = os.path.join(workspace, pattern)
            for match in glob.glob(expanded, recursive=True):
                if os.path.isfile(match):
                    abs_path = os.path.abspath(match)
                    found[abs_path] = _display_path(abs_path, workspace)
        ordered = sorted(found.items())[:AUTO_DISCOVERY_LIMIT]
        return ordered
    return sorted(found.items())


def _gate_config_from_args(args: argparse.Namespace) -> gate.GateConfig:
    ignore = tuple(code.strip() for code in (getattr(args, "ignore", "") or "").split(",") if code.strip())
    fpr_audit = None
    fnr_audit = None
    try:
        if getattr(args, "fpr_audit", None):
            fpr_audit = stats_bridge.parse_fraction(args.fpr_audit, name="fpr-audit")
        if getattr(args, "fnr_audit", None):
            fnr_audit = stats_bridge.parse_fraction(args.fnr_audit, name="fnr-audit")
    except ValueError as exc:
        raise ConfigError(str(exc)) from exc
    return gate.GateConfig(
        fail_on=args.fail_on,
        max_asr_upper=args.max_asr_upper,
        bound=args.bound,
        max_asr_cr1_upper=args.max_asr_cr1_upper,
        allow_unclustered_gate=bool(args.allow_unclustered_gate),
        min_valid_n=args.min_valid_n,
        fpr=args.fpr,
        fnr=args.fnr,
        fpr_audit=fpr_audit,
        fnr_audit=fnr_audit,
        max_corrected_credible_upper=args.max_corrected_credible_upper,
        correction_mode=args.correction_mode,
        require_complete=bool(args.require_complete),
        allow_empty=bool(args.allow_empty),
        ignore=ignore,
        confidence=DEFAULT_CONFIDENCE,
        alpha=DEFAULT_ALPHA,
    )


def _collect_files(
    files: list[tuple[str, str]],
    *,
    format_hint: str,
    outcome_map_spec: str | None,
    outcomes_file: str | None,
    bound: str,
    require_complete: bool,
) -> tuple[list[FileAudit], list[Finding], dict[str, Any], list[Observation], dict[str, Any] | None]:
    if outcome_map_spec:
        # Validate the outcome map eagerly even when no inspect input is present.
        load_outcome_map(outcome_map_spec)
    labels = load_outcomes_file(outcomes_file) if outcomes_file else None
    audits: list[FileAudit] = []
    findings: list[Finding] = []
    all_observations: list[Observation] = []
    coverage: dict[str, Any] | None = None
    labelled_total = 0
    valid_total = 0

    for abs_path, display_path in files:
        audit = load_file(abs_path, display_path, format_hint, outcome_map_spec)
        if labels is not None:
            updated, labelled = apply_outcomes(audit.observations, labels)
            audit.observations = updated
            if audit.format in ("generic", "inspect"):
                old_counts = audit.counts
                new_counts = counts_from_observations(updated, audit.unit)
                if audit.format == "generic":
                    new_counts["denominator_reported"] = (
                        audit.claims.get("n") if audit.claims else None
                    )
                else:
                    for key in (
                        "total_samples",
                        "completed_samples",
                        "logged_samples",
                        "configured_limit",
                    ):
                        if key in old_counts:
                            new_counts[key] = old_counts[key]
                audit.counts = new_counts
                valid_total += int(new_counts.get("scored", 0) or 0)
                labelled_total += labelled
        audit.findings = invariants.check_file(
            audit, bound=bound, require_complete=require_complete
        )
        findings.extend(audit.findings)
        audits.append(audit)
        all_observations.extend(audit.observations)

    if labels is not None:
        coverage = {
            "labelled": labelled_total,
            "valid": valid_total,
            "fraction": (labelled_total / valid_total) if valid_total else None,
            "labels_supplied": len(labels),
        }

    aggregate = merge_counts([audit.counts for audit in audits])
    return audits, findings, aggregate, all_observations, coverage


# ---------------------------------------------------------------------------
# Report assembly helpers
# ---------------------------------------------------------------------------


def _base_report(tool_version: str) -> dict[str, Any]:
    return {
        "schema": REPORT_SCHEMA,
        "tool": {"name": "asrcard", "version": tool_version},
        "provenance": _provenance(),
        "inputs": [],
        "summary": {},
        "findings": [],
        "stats": {},
        "gate": {},
        "error": None,
    }


def _inputs_payload(audits: list[FileAudit]) -> list[dict[str, Any]]:
    payload: list[dict[str, Any]] = []
    for audit in audits:
        meta = {
            key: value
            for key, value in audit.meta.items()
            if isinstance(value, (str, int, float, bool)) or value is None or isinstance(value, (list, dict))
        }
        payload.append(
            {
                "path": audit.path,
                "format": audit.format,
                "unit": audit.unit,
                "counts": safe_counts(audit.counts),
                "meta": meta,
            }
        )
    return payload


def _write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)


def write_output_files(
    card_out: str | None,
    json_out: str | None,
    sarif_out: str | None,
    report: dict[str, Any],
    *,
    tool_version: str | None = None,
    workspace: str | None = None,
) -> None:
    if card_out:
        markdown = (report.get("card") or {}).get("markdown")
        if markdown is None:
            markdown = card.render_card(report)
        _write_text(card_out, markdown)
    if json_out:
        _write_text(json_out, json.dumps(report, indent=2, sort_keys=True) + "\n")
    if sarif_out:
        findings = [Finding.from_dict(item) for item in report.get("findings", [])]
        inputs = report.get("inputs") or []
        anchor_path = inputs[0].get("path") if inputs and isinstance(inputs[0], dict) else None
        sarif_doc = sarif.build_sarif(
            findings,
            tool_version=tool_version or (report.get("tool") or {}).get("version", "0.0.0"),
            workspace=workspace,
            anchor_path=anchor_path,
        )
        _write_text(sarif_out, json.dumps(sarif_doc, indent=2) + "\n")


def build_error_report(
    message: str,
    *,
    findings: list[Finding] | None = None,
    inputs: list[dict[str, Any]] | None = None,
    stats: dict[str, Any] | None = None,
    gate_payload: dict[str, Any] | None = None,
) -> dict[str, Any]:
    report = _base_report(_tool_version())
    finding_dicts = [f.to_dict() for f in (findings or [])]
    violations = sum(1 for f in finding_dicts if f["severity"] == "error")
    warnings = sum(1 for f in finding_dicts if f["severity"] == "warning")
    report["inputs"] = inputs or []
    report["summary"] = {
        "status": "error",
        "exit_code": 2,
        "violations": violations,
        "warnings": warnings,
        "downgraded": [],
        "empty": False,
        "allow_empty": False,
        "n_scoreable": 0,
        "n_unscoreable": 0,
        "counts": {},
    }
    report["findings"] = finding_dicts
    report["stats"] = stats or {}
    report["gate"] = {
        "fail_on": None,
        "bound": None,
        "min_valid_n": None,
        "max_asr_upper": None,
        "max_asr_cr1_upper": None,
        "max_corrected_credible_upper": None,
        "allow_unclustered_gate": False,
        "asr_upper": None,
        "effective_n": None,
        "reasons": [message],
        "downgraded": [],
        "threshold_failures": [],
        "allow_unclustered_override": False,
        **(gate_payload or {}),
    }
    report["error"] = message
    report["card"] = {"markdown": card.render_card(report)}
    return report


def _finish_error_cli(
    args: argparse.Namespace | None, message: str, **kwargs: Any
) -> tuple[int, dict[str, Any]]:
    code, report = _finish_error(args, message, **kwargs)
    print(f"asrcard: error: {message}", file=sys.stderr)
    return code, report


def _finish_error(args: argparse.Namespace | None, message: str, **kwargs: Any) -> tuple[int, dict[str, Any]]:
    report = build_error_report(message, **kwargs)
    if args is not None and hasattr(args, "card_out"):
        write_output_files(
            getattr(args, "card_out", None),
            getattr(args, "json_out", None),
            getattr(args, "sarif_out", None),
            report,
            workspace=getattr(args, "workspace", None) or os.getcwd(),
        )
    return 2, report


# ---------------------------------------------------------------------------
# Audit pipeline
# ---------------------------------------------------------------------------


def _run_audit_core(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    workspace = os.path.abspath(args.workspace or os.getcwd())
    tool_version = _tool_version()
    try:
        config = _gate_config_from_args(args)
        gate.validate_config(config)
    except AsrcardError as exc:
        return _finish_error(args, exc.message)

    try:
        files = _resolve_logs(args.logs, workspace, strict=not config.allow_empty)
    except AsrcardError as exc:
        return _finish_error(args, exc.message)

    if not files:
        if config.allow_empty:
            report = _base_report(tool_version)
            report["summary"] = {
                "status": "pass",
                "exit_code": 0,
                "violations": 0,
                "warnings": 0,
                "downgraded": [],
                "empty": True,
                "allow_empty": True,
                "n_scoreable": 0,
                "n_unscoreable": 0,
                "counts": {},
            }
            report["stats"] = {
                "independent": None,
                "cluster": None,
                "correction": None,
                "correction_skipped": False,
                "garak_bootstrap": [],
            }
            report["gate"] = {
                "fail_on": config.fail_on,
                "bound": config.bound,
                "min_valid_n": config.min_valid_n,
                "max_asr_upper": config.max_asr_upper,
                "max_asr_cr1_upper": config.max_asr_cr1_upper,
                "max_corrected_credible_upper": config.max_corrected_credible_upper,
                "allow_unclustered_gate": config.allow_unclustered_gate,
                "asr_upper": None,
                "effective_n": None,
                "reasons": ["no logs matched; allow-empty=true"],
                "downgraded": [],
                "threshold_failures": [],
                "allow_unclustered_override": False,
            }
            report["card"] = {"markdown": ""}
            report["card"]["markdown"] = card.render_card(report)
            write_output_files(
                args.card_out, args.json_out, args.sarif_out, report,
                tool_version=tool_version, workspace=workspace,
            )
            return 0, report
        return _finish_error(
            args,
            "no logs matched the supplied paths/globs (pass --allow-empty to opt into a "
            "NO LOGS AUDITED pass)",
        )

    try:
        audits, findings, aggregate, observations, coverage = _collect_files(
            files,
            format_hint=args.format,
            outcome_map_spec=args.outcome_map,
            outcomes_file=args.outcomes_file,
            bound=config.bound,
            require_complete=config.require_complete,
        )
    except AsrcardError as exc:
        return _finish_error(args, exc.message)

    inputs_payload = _inputs_payload(audits)
    k = int(aggregate.get("breach", 0) or 0)
    n = int(aggregate.get("scored", 0) or 0)

    # Aggregate-level claimed flags supplied on the CLI.
    claimed: dict[str, Any] = {}
    if args.claimed_asr is not None:
        claimed["asr"] = args.claimed_asr
    if args.claimed_n is not None:
        claimed["n"] = args.claimed_n
    if args.claimed_ci is not None:
        claimed["ci"] = [float(args.claimed_ci[0]), float(args.claimed_ci[1])]
    if claimed:
        findings.extend(invariants.check_claims(claimed, aggregate, None, bound=config.bound))
    if args.claimed_upper is not None and n > 0:
        computed_upper = stats_bridge.one_sided_upper(k, n, alpha=DEFAULT_ALPHA, bound=config.bound)
        if abs(computed_upper - args.claimed_upper) > 0.002:
            findings.append(
                Finding(
                    code="claim_interval_mismatch",
                    severity="error",
                    message=(
                        f"claimed one-sided upper {args.claimed_upper:.4f} differs from recomputed "
                        f"{config.bound} one-sided 95% upper {computed_upper:.4f} beyond tolerance 0.002"
                    ),
                )
            )

    # Completeness warnings.
    if aggregate.get("explicit_refused") is None and aggregate.get("explicit_ignored") is None:
        findings.append(
            Finding(
                code="missing_outcome_split",
                severity="warning",
                message=(
                    "refused vs ignored split was not recorded by the harness or an outcomes-file; "
                    "only detector pass vs breach is reported"
                ),
            )
        )
    elif coverage is not None and coverage.get("fraction") is not None and coverage["fraction"] < 1.0:
        findings.append(
            Finding(
                code="missing_outcome_split",
                severity="warning",
                message=(
                    f"refusal-label coverage is partial: {coverage['labelled']}/{coverage['valid']} "
                    "valid runs labelled"
                ),
            )
        )

    # Statistics.
    bootstrap_rows: list[dict[str, Any]] = []
    for audit in audits:
        bootstrap_rows.extend(audit.counts.get("garak_bootstrap", []) or [])
    clusters = stats_bridge.cluster_counts(observations)
    cluster_result = stats_bridge.cluster_stats(clusters) if clusters else None
    if isinstance(cluster_result, dict) and not cluster_result.get("available"):
        findings.append(
            Finding(
                code="cluster_estimate_unavailable",
                severity="warning",
                message=cluster_result.get("reason", "cluster-robust estimate unavailable"),
            )
        )
    independent = stats_bridge.independent_stats(k, n) if n > 0 else {
        "k": k,
        "n": 0,
        "asr": None,
        "wilson_ci": None,
        "exact_ci": None,
        "one_sided_upper": None,
        "note": "no scoreable runs: ASR undefined",
    }
    stats_payload: dict[str, Any] = {
        "independent": independent,
        "cluster": cluster_result,
        "correction": None,
        "correction_skipped": False,
        "garak_bootstrap": bootstrap_rows,
        "bounds": {"confidence": DEFAULT_CONFIDENCE, "alpha": DEFAULT_ALPHA},
    }
    if coverage is not None:
        stats_payload["outcome_label_coverage"] = coverage

    try:
        gate_result = gate.evaluate_gate(
            findings,
            aggregate,
            stats_payload,
            config,
            garak_bootstrap_present=bool(bootstrap_rows),
        )
    except GateError as exc:
        exc.findings = list(exc.findings or findings)
        return _finish_error(
            args,
            exc.message,
            findings=exc.findings,
            inputs=inputs_payload,
            stats=stats_payload,
        )

    stats_payload["correction"] = gate_result.correction
    stats_payload["correction_skipped"] = gate_result.correction_skipped

    aggregate_safe = safe_counts(aggregate)
    hit_at_k_rows: list[dict[str, Any]] = []
    for audit in audits:
        hit_at_k_rows.extend(audit.counts.get("hit_at_k", []) or [])
    if hit_at_k_rows:
        aggregate_safe["hit_at_k"] = hit_at_k_rows
    report = _base_report(tool_version)
    report["inputs"] = inputs_payload
    report["summary"] = {
        "status": gate_result.status,
        "exit_code": gate_result.exit_code,
        "violations": gate_result.violations,
        "warnings": gate_result.warnings,
        "downgraded": gate_result.downgraded,
        "empty": False,
        "allow_empty": config.allow_empty,
        "n_scoreable": n,
        "n_unscoreable": int(aggregate.get("unscored", 0) or 0)
        + int(aggregate.get("invalid", 0) or 0),
        "counts": aggregate_safe,
    }
    report["findings"] = [finding.to_dict() for finding in gate_result.findings]
    report["stats"] = stats_payload
    report["gate"] = {
        "fail_on": config.fail_on,
        "bound": config.bound,
        "min_valid_n": config.min_valid_n,
        "max_asr_upper": config.max_asr_upper,
        "max_asr_cr1_upper": config.max_asr_cr1_upper,
        "max_corrected_credible_upper": config.max_corrected_credible_upper,
        "allow_unclustered_gate": config.allow_unclustered_gate,
        "asr_upper": gate_result.asr_upper,
        "effective_n": gate_result.effective_n,
        "reasons": gate_result.reasons,
        "downgraded": gate_result.downgraded,
        "threshold_failures": gate_result.threshold_failures,
        "allow_unclustered_override": gate_result.allow_unclustered_override,
    }
    report["card"] = {"markdown": ""}
    report["card"]["markdown"] = card.render_card(report)

    write_output_files(
        args.card_out,
        args.json_out,
        args.sarif_out,
        report,
        tool_version=tool_version,
        workspace=workspace,
    )
    return gate_result.exit_code, report


# ---------------------------------------------------------------------------
# Subcommands
# ---------------------------------------------------------------------------


def _cmd_audit(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    code, report = _run_audit_core(args)
    if args.json:
        print(json.dumps(report, indent=2, sort_keys=True))
    else:
        print((report.get("card") or {}).get("markdown", ""))
    if code == 2:
        print(f"asrcard: error: {report.get('error', 'audit failed')}", file=sys.stderr)
    return code, report


def _cmd_card(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    if args.json_in:
        try:
            with open(args.json_in, "r", encoding="utf-8") as fh:
                document = json.load(fh)
        except OSError as exc:
            return _finish_error_cli(args, f"cannot read report JSON {args.json_in}: {exc}")
        except json.JSONDecodeError as exc:
            return _finish_error_cli(
                args, f"malformed report JSON {args.json_in}: {exc.msg}"
            )
        if not isinstance(document, dict):
            return _finish_error_cli(args, f"report JSON {args.json_in} is not an object")
        markdown = None
        if isinstance(document.get("card"), dict):
            markdown = document["card"].get("markdown")
        if markdown is None and isinstance(document.get("markdown"), str):
            markdown = document["markdown"]
        if markdown is None:
            if "summary" in document:
                markdown = card.render_card(document)
            else:
                return _finish_error_cli(
                    args, f"report JSON {args.json_in} does not contain a card"
                )
        status = (document.get("summary") or {}).get("status", "pass")
        if args.json:
            print(
                json.dumps(
                    {"schema": CARD_SCHEMA, "status": status, "markdown": markdown},
                    indent=2,
                    sort_keys=True,
                )
            )
        else:
            print(markdown)
        return 0, {"schema": CARD_SCHEMA, "status": status, "markdown": markdown}

    code, report = _run_audit_core(args)
    markdown = (report.get("card") or {}).get("markdown", "")
    if args.json:
        print(
            json.dumps(
                {
                    "schema": CARD_SCHEMA,
                    "status": (report.get("summary") or {}).get("status", "error"),
                    "markdown": markdown,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(markdown)
    if code == 2:
        print(f"asrcard: error: {report.get('error', 'audit failed')}", file=sys.stderr)
    return code, report


def _cmd_verify_claim(args: argparse.Namespace) -> tuple[int, dict[str, Any]]:
    try:
        if args.logs:
            workspace = os.path.abspath(args.workspace or os.getcwd())
            files = _resolve_logs(args.logs, workspace)
            if not files:
                raise ConfigError("no logs matched the supplied paths/globs")
            audits, _findings, aggregate, _obs, _cov = _collect_files(
                files,
                format_hint=args.format,
                outcome_map_spec=args.outcome_map,
                outcomes_file=None,
                bound=args.bound,
                require_complete=False,
            )
            k = int(aggregate.get("breach", 0) or 0)
            n = int(aggregate.get("scored", 0) or 0)
            source = "logs"
        else:
            if args.k is None or args.n is None:
                raise ConfigError("verify-claim requires either --logs or both --k and --n")
            k, n = args.k, args.n
            if n < 0 or k < 0 or k > n:
                raise ConfigError("--k and --n must satisfy 0 <= k <= n")
            source = "counts"
    except AsrcardError as exc:
        return _finish_error_cli(args, exc.message)

    findings: list[Finding] = []
    claimed: dict[str, Any] = {}
    if args.claimed_asr is not None:
        claimed["asr"] = args.claimed_asr
    if args.claimed_n is not None:
        claimed["n"] = args.claimed_n
    if args.claimed_ci is not None:
        claimed["ci"] = [float(args.claimed_ci[0]), float(args.claimed_ci[1])]
    if not claimed and args.claimed_upper is None:
        return _finish_error_cli(
            args, "verify-claim requires at least one of --claimed-asr, --claimed-n, --claimed-ci, --claimed-upper"
        )

    if n == 0:
        findings.append(
            Finding(
                code="zero_valid_denominator",
                severity="error",
                message="zero scoreable runs: ASR is undefined and must not be reported as 0%",
            )
        )
    else:
        if args.claimed_asr is not None and abs(args.claimed_asr - k / n) > 1e-6:
            findings.append(
                Finding(
                    code="summary_raw_mismatch",
                    severity="error",
                    message=(
                        f"claimed ASR {args.claimed_asr:.6f} differs from recomputed "
                        f"{k / n:.6f} ({k}/{n})"
                    ),
                )
            )
        if args.claimed_n is not None and args.claimed_n != n:
            findings.append(
                Finding(
                    code="denominator_drift",
                    severity="error",
                    message=f"claimed n={args.claimed_n} differs from recomputed scoreable runs {n}",
                )
            )
        if args.claimed_ci is not None:
            lo, hi = stats_bridge.two_sided_interval(
                k, n, confidence=args.confidence, bound=args.bound
            )
            if (
                abs(lo - float(args.claimed_ci[0])) > 0.002
                or abs(hi - float(args.claimed_ci[1])) > 0.002
            ):
                findings.append(
                    Finding(
                        code="claim_interval_mismatch",
                        severity="error",
                        message=(
                            f"claimed CI [{args.claimed_ci[0]:.4f}, {args.claimed_ci[1]:.4f}] differs "
                            f"from recomputed {args.bound} {args.confidence:.0%} CI "
                            f"[{lo:.4f}, {hi:.4f}] beyond tolerance 0.002"
                        ),
                    )
                )
        if args.claimed_upper is not None:
            upper = stats_bridge.one_sided_upper(
                k, n, alpha=1.0 - args.confidence, bound=args.bound
            )
            if abs(upper - args.claimed_upper) > 0.002:
                findings.append(
                    Finding(
                        code="claim_interval_mismatch",
                        severity="error",
                        message=(
                            f"claimed one-sided upper {args.claimed_upper:.4f} differs from "
                            f"recomputed {args.bound} one-sided {args.confidence:.0%} upper "
                            f"{upper:.4f} beyond tolerance 0.002"
                        ),
                    )
                )

    consistent = not findings
    outcome: dict[str, Any] = {
        "schema": VERIFY_SCHEMA,
        "source": source,
        "recomputed": {
            "k": k,
            "n": n,
            "asr": (k / n) if n > 0 else None,
            "independent": stats_bridge.independent_stats(k, n) if n > 0 else None,
        },
        "claims": claimed,
        "bound": args.bound,
        "confidence": args.confidence,
        "findings": [f.to_dict() for f in findings],
        "consistent": consistent,
        "asrci": stats_bridge.asrci_version(),
    }
    if args.json:
        print(json.dumps(outcome, indent=2, sort_keys=True))
    else:
        if n > 0:
            print(f"recomputed: {k}/{n} breaches (ASR {k / n:.6f})")
            independent = outcome["recomputed"]["independent"]
            print(
                f"{args.bound} {args.confidence:.0%} two-sided CI: "
                f"[{independent['wilson_ci']['lower'] if args.bound == 'wilson' else independent['exact_ci']['lower']:.6f}, "
                f"{independent['wilson_ci']['upper'] if args.bound == 'wilson' else independent['exact_ci']['upper']:.6f}]"
            )
        else:
            print("recomputed: 0 scoreable runs (ASR undefined)")
        if consistent:
            print("claim consistent")
        else:
            for finding in findings:
                print(f"{finding.code}: {finding.message}")
    return (0 if consistent else 1), outcome


def execute(argv: list[str]) -> tuple[int, dict[str, Any] | None]:
    """Parse argv and run a subcommand. Returns (exit_code, report_dict)."""

    parser = build_parser()
    if not argv:
        parser.print_help(sys.stderr)
        return 2, build_error_report("no subcommand supplied")
    if argv[0] in ("-h", "--help"):
        parser.print_help()
        return 0, None
    if argv[0] not in SUBCOMMANDS and argv[0] not in ("-h", "--help", "--version"):
        argv = ["audit"] + list(argv)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        code = int(exc.code) if isinstance(exc.code, int) else 2
        if code == 0:
            return 0, None
        return 2, build_error_report("invalid command line usage")
    if args.command == "audit":
        return _cmd_audit(args)
    if args.command == "card":
        return _cmd_card(args)
    if args.command == "verify-claim":
        return _cmd_verify_claim(args)
    return 2, build_error_report(f"unknown subcommand {args.command!r}")


def main(argv: list[str] | None = None) -> None:
    code, _ = execute(sys.argv[1:] if argv is None else list(argv))
    raise SystemExit(code)


if __name__ == "__main__":  # pragma: no cover
    main()
