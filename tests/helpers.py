from __future__ import annotations

from sparkward.audit import audit_sources


def rules_for(source: str, ignore: set[str] | None = None) -> list[str]:
    result = audit_sources([("job.py", source.encode())], ignore)
    return [f["rule"] for f in result["files"][0]["findings"]]


def findings_for(source: str) -> list[dict]:
    return audit_sources([("job.py", source.encode())])["files"][0]["findings"]


HEAD = "from pyspark.sql import SparkSession\nimport pyspark.sql.functions as F\n"
