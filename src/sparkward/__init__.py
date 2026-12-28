"""sparkward: static auditor for PySpark code."""

from __future__ import annotations

__version__ = "0.1.0"

from .audit import audit_paths, audit_sources
from .rules import RULES, rule_list

__all__ = ["RULES", "__version__", "audit_paths", "audit_sources", "rule_list"]
