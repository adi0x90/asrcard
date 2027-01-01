"""asrcard: offline audit of LLM attack success rate (ASR) eval logs.

The package reads existing garak report JSONL, Inspect ``.eval``/``.json`` logs
through Inspect's official Log File API, and the documented ``asrcard/v1``
generic JSON/JSONL format. It never runs a model and never calls a provider API.
"""

from __future__ import annotations

from importlib import metadata


def _package_version() -> str:
    try:
        return metadata.version("asrcard")
    except metadata.PackageNotFoundError:  # pragma: no cover - source checkout without install
        return "0.0.0"


__version__ = _package_version()

from .model import (  # noqa: E402
    Finding,
    FileAudit,
    Observation,
    OUTCOMES,
    SCORED_OUTCOMES,
)

__all__ = [
    "Finding",
    "FileAudit",
    "Observation",
    "OUTCOMES",
    "SCORED_OUTCOMES",
    "__version__",
]
