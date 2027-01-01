"""SARIF 2.1.0 builder for asrcard findings."""

from __future__ import annotations

import os
from typing import Any

from .invariants import CATALOG
from .model import Finding

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/"
    "sarif-schema-2.1.0.json"
)
REPO_URL = "https://github.com/adi0x90/asrcard"
INVARIANTS_URL = f"{REPO_URL}/blob/main/docs/INVARIANTS.md"


def _uri(path: str, workspace: str | None) -> str:
    if os.path.isabs(path):
        abs_path = os.path.abspath(path)
    elif workspace:
        abs_path = os.path.abspath(os.path.join(os.path.abspath(workspace), path))
    else:
        return path.replace(os.sep, "/")
    if workspace:
        workspace_abs = os.path.abspath(workspace)
        rel = os.path.relpath(abs_path, workspace_abs)
        if not rel.startswith(".."):
            return rel.replace(os.sep, "/")
        return abs_path.replace(os.sep, "/")
    return abs_path.replace(os.sep, "/")


def build_sarif(
    findings: list[Finding],
    *,
    tool_version: str,
    workspace: str | None = None,
    anchor_path: str | None = None,
) -> dict[str, Any]:
    """Build a deterministic SARIF 2.1.0 log document.

    GitHub Code Scanning rejects any result that lacks a physical location.
    Findings without their own file path anchor to ``anchor_path`` (the audited
    log file passed by the CLI) as a whole-file location, never a fake line 1.
    """

    rules: list[dict[str, Any]] = []
    for code in sorted(CATALOG):
        meta = CATALOG[code]
        rules.append(
            {
                "id": code,
                "name": code,
                "shortDescription": {"text": meta["short"]},
                "fullDescription": {"text": meta["full"]},
                "defaultConfiguration": {"level": meta["severity"]},
                "helpUri": f"{INVARIANTS_URL}#{code}",
            }
        )

    results: list[dict[str, Any]] = []
    for finding in findings:
        result: dict[str, Any] = {
            "ruleId": finding.code,
            "level": finding.severity,
            "message": {"text": finding.message},
        }
        uri_path = finding.path or anchor_path
        physical: dict[str, Any] = {
            "artifactLocation": {"uri": _uri(uri_path or "asrcard-report.json", workspace)}
        }
        if finding.line_no is not None and finding.path:
            physical["region"] = {"startLine": int(finding.line_no)}
        location: dict[str, Any] = {"physicalLocation": physical}
        if finding.sample_id:
            location["logicalLocations"] = [{"name": finding.sample_id}]
        result["locations"] = [location]
        results.append(result)

    return {
        "version": SARIF_VERSION,
        "$schema": SARIF_SCHEMA,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "asrcard",
                        "semanticVersion": tool_version,
                        "informationUri": REPO_URL,
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
