# Changelog

## 0.1.0 (2026-12-28)

First version.

- Statically audits PySpark `.py` files, directories of files, or several paths at once, using Python's `ast` module. PySpark, Spark and Java do not need to be installed, and there are no runtime dependencies.
- 19 rules (5 error, 10 warning, 4 info): syntax errors, hardcoded secrets, SQL injection in `spark.sql(...)`, unbounded `.collect()` and `.toPandas()`, `.repartition(1)` or `.coalesce(1)` before a write, Python UDFs, cross joins, `inferSchema`, `withColumn(...)` in loops, `SELECT *`, cached DataFrames without `.unpersist()`, wildcard imports from `pyspark.sql.functions`, `count()` emptiness checks, hardcoded local masters, deprecated contexts, missing app names, debug output, missing `spark.stop()`, and writes without `.mode(...)`.
- Files that do not use PySpark are skipped, apart from syntax errors.
- Inline suppression with `# sparkward: ignore=RULE_ID` and `--ignore RULE_ID`.
- Text, JSON, Markdown and SARIF reports, with `--fail-on error|warning|info|none`.
- Commands: `audit`, `rules` and `demo` (with `--clean`).
