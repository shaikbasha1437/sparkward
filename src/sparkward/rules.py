"""Rule catalog for sparkward."""

from __future__ import annotations

from typing import Any

SEVERITIES = ("error", "warning", "info")
SEV_ORDER = {"error": 0, "warning": 1, "info": 2}

# id, severity, category, description, fix
_RULES: list[tuple[str, str, str, str, str]] = [
    (
        "syntax-error",
        "error",
        "syntax",
        "The file is not valid Python (or cannot be decoded), so it cannot be analyzed or run.",
        "Fix the syntax error and run the audit again.",
    ),
    (
        "hardcoded-secret",
        "error",
        "security",
        "A password, token, API key or other secret is written as a literal in the code.",
        "Read the secret at runtime from an environment variable, a secrets manager, "
        "or the cluster's secret store.",
    ),
    (
        "sql-injection",
        "error",
        "security",
        "spark.sql(...) receives a query built with an f-string, .format(...), % formatting "
        "or + concatenation.",
        "Keep the query text constant and pass values separately, for example with "
        "spark.sql(query, args={...}) or a temporary view.",
    ),
    (
        "unbounded-collect",
        "error",
        "reliability",
        ".collect() or .toPandas() is called without .limit(...) in the call chain, so the "
        "whole DataFrame can be pulled to the driver and exhaust its memory.",
        "Add .limit(n) before collecting, write the result to storage, or aggregate it first.",
    ),
    (
        "single-partition-write",
        "error",
        "performance",
        ".repartition(1) or .coalesce(1) feeds a write, so the whole output is written by one "
        "task as a single file.",
        "Write with a sensible number of partitions, or size the output with "
        "spark.sql.adaptive settings or maxRecordsPerFile.",
    ),
    (
        "python-udf",
        "warning",
        "performance",
        "A Python UDF (udf(...), @udf or spark.udf.register(...)) moves rows between the JVM "
        "and Python and blocks Catalyst optimizations.",
        "Use built-in pyspark.sql.functions, or a pandas_udf when Python logic is unavoidable.",
    ),
    (
        "cross-join",
        "warning",
        "performance",
        'An explicit cross join (.crossJoin(...) or how="cross") multiplies the row counts '
        "of both sides.",
        "Join on a key, or make the cross join intentional and keep one side small.",
    ),
    (
        "infer-schema",
        "warning",
        "reliability",
        "inferSchema is enabled for a CSV or JSON read, which adds an extra pass over the data "
        "and can infer a different schema when the input changes.",
        "Define the schema explicitly with .schema(StructType(...)).",
    ),
    (
        "withcolumn-in-loop",
        "warning",
        "performance",
        "withColumn(...) is called inside a for or while loop, which grows the query plan on "
        "every iteration.",
        "Build the columns in one .select(...) or .withColumns({...}) call.",
    ),
    (
        "select-star",
        "warning",
        "maintainability",
        'SELECT * or .select("*") reads every column, including ones the job does not use.',
        "List the columns the job needs.",
    ),
    (
        "cache-without-unpersist",
        "warning",
        "reliability",
        ".cache() or .persist() has no matching .unpersist() in the same function or module, "
        "so cached data can hold memory or disk until the application ends.",
        "Call .unpersist() on the cached DataFrame when it is no longer needed.",
    ),
    (
        "wildcard-functions-import",
        "warning",
        "correctness",
        "from pyspark.sql.functions import * shadows Python built-ins such as min, max, sum, "
        "round and abs.",
        "Import pyspark.sql.functions as F and call F.min(...), F.sum(...) and so on.",
    ),
    (
        "count-emptiness-check",
        "warning",
        "performance",
        "count() == 0 or count() > 0 counts every row just to test whether the DataFrame is empty.",
        "Use df.isEmpty() (Spark 3.3+) or df.limit(1).count() == 0.",
    ),
    (
        "hardcoded-local-master",
        "warning",
        "portability",
        'SparkSession.builder sets .master("local..."), which pins the job to local mode '
        "when it is submitted to a cluster.",
        "Remove .master(...) from job code and pass --master to spark-submit.",
    ),
    (
        "deprecated-context",
        "warning",
        "compatibility",
        "SparkContext(), SQLContext() or HiveContext() is used instead of SparkSession.builder.",
        "Create the session with SparkSession.builder and use spark.sparkContext if needed.",
    ),
    (
        "missing-app-name",
        "info",
        "metadata",
        "SparkSession.builder is used without .appName(...) or spark.app.name, so the "
        "application shows up with a default name.",
        'Add .appName("...") to the builder.',
    ),
    (
        "debug-output",
        "info",
        "maintainability",
        ".show() or .printSchema() is left in the job code.",
        "Remove debug output, or guard it behind a debug flag or logger.",
    ),
    (
        "missing-spark-stop",
        "info",
        "reliability",
        "The script creates a SparkSession but never calls spark.stop().",
        "Call spark.stop() when the job finishes, for example in a finally block.",
    ),
    (
        "write-without-mode",
        "info",
        "reliability",
        "A DataFrame is written without an explicit .mode(...), so the default mode (error) "
        "applies and reruns fail when the output already exists.",
        'Add .mode("overwrite") or .mode("append") to make the rerun behavior explicit.',
    ),
]

RULES: dict[str, dict[str, str]] = {
    r[0]: {"id": r[0], "severity": r[1], "category": r[2], "description": r[3], "fix": r[4]}
    for r in _RULES
}


def rule_list() -> list[dict[str, Any]]:
    """The catalog as a list of dicts, in catalog order."""
    return [dict(RULES[k]) for k in RULES]
