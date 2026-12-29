# sparkward

sparkward statically audits PySpark code. It is a Python library and command-line tool with no runtime dependencies, and it does not need PySpark, Spark or Java to be installed: it parses each `.py` file with Python's `ast` module and never imports or runs it. Every finding has a stable rule id, a severity, a category, a line and column, an explanation and a suggested fix.

It reports syntax errors, hardcoded passwords, tokens and keys (including JDBC URLs with embedded passwords and `.option("password", ...)` or `spark.conf.set(...)` with literal secrets), SQL built with f-strings, `.format(...)`, `%` formatting or `+` concatenation and passed to `spark.sql(...)`, `.collect()` or `.toPandas()` without a `.limit(...)`, and `.repartition(1)` or `.coalesce(1)` feeding a write. It also warns about Python UDFs, cross joins, `inferSchema`, `withColumn(...)` inside loops, `SELECT *`, cached DataFrames that are never unpersisted, `from pyspark.sql.functions import *`, `count()` emptiness checks, hardcoded `.master("local...")`, and `SparkContext()`, `SQLContext()` or `HiveContext()`. Info findings cover a missing `.appName(...)`, debug `.show()` or `.printSchema()` calls, a missing `spark.stop()`, and writes without an explicit `.mode(...)`.

Files that do not import or reference PySpark are skipped, apart from syntax errors, so a directory of mixed Python code can be audited as a whole.

## Install

[![PyPI](https://img.shields.io/pypi/v/sparkward)](https://pypi.org/project/sparkward/)
[![CI](https://github.com/shaikbasha1437/sparkward/actions/workflows/ci.yml/badge.svg)](https://github.com/shaikbasha1437/sparkward/actions/workflows/ci.yml)

Install from PyPI:

```bash
pip install sparkward
```

Or install from GitHub:

```bash
pip install "sparkward @ git+https://github.com/shaikbasha1437/sparkward.git"
```

Python 3.11 or newer is required. There are no runtime dependencies.

## Command line

```bash
sparkward audit jobs/orders_job.py             # one file
sparkward audit jobs/ other/etl.py             # several files and directories
sparkward audit jobs/ --format markdown        # text (default), json, markdown or sarif
sparkward audit jobs/ --format sarif -o sparkward.sarif
sparkward audit jobs/ --fail-on warning        # error (default), warning, info or none
sparkward audit jobs/ --ignore debug-output,select-star
sparkward rules                                # list the rule catalog
sparkward rules --json
sparkward demo                                 # audit the bundled sample job with planted issues
sparkward demo --clean                         # audit the bundled clean sample job
sparkward --version
```

A directory is searched recursively for `*.py` files, skipping `.git`, `node_modules`, virtualenvs and `__pycache__`.

Exit codes: `0` when the gate passes, `1` when a finding at or above `--fail-on` exists (`error` by default; `warning` also fails on warnings, `info` fails on any finding, `none` never fails), and `2` for bad input such as a missing path or an unknown rule id.

### Example output

`sparkward demo` prints:

```text
samples/planted_job.py
       4:1  WARNING  wildcard-functions-import  [correctness]
                     from pyspark.sql.functions import * shadows Python built-ins such as min, max, sum, round and abs.
                     Fix: Import pyspark.sql.functions as F and call F.min(...), F.sum(...) and so on.
       8:1  ERROR    hardcoded-secret  [security]
                     DB_PASSWORD is assigned a hardcoded secret.
                     Fix: Read the secret at runtime from an environment variable, a secrets manager, or the cluster's secret store.
      9:12  ERROR    hardcoded-secret  [security]
                     A JDBC URL with an embedded password is written in the file.
                     Fix: Read the secret at runtime from an environment variable, a secrets manager, or the cluster's secret store.
      11:9  WARNING  hardcoded-local-master  [portability]
                     .master("local[*]") pins the session to local mode.
                     Fix: Remove .master(...) from job code and pass --master to spark-submit.
      11:9  INFO     missing-app-name  [metadata]
                     SparkSession.builder is used without .appName(...) or spark.app.name.
                     Fix: Add .appName("...") to the builder.
      11:9  INFO     missing-spark-stop  [reliability]
                     This file creates a SparkSession but never calls spark.stop().
                     Fix: Call spark.stop() when the job finishes, for example in a finally block.
      12:1  ERROR    hardcoded-secret  [security]
                     .set(...) sets "spark.jdbc.password" to a hardcoded secret.
                     Fix: Read the secret at runtime from an environment variable, a secrets manager, or the cluster's secret store.
     13:10  WARNING  deprecated-context  [compatibility]
                     SQLContext() is used; SparkSession.builder is the supported entry point.
                     Fix: Create the session with SparkSession.builder and use spark.sparkContext if needed.
     15:10  WARNING  infer-schema  [reliability]
                     .option("inferSchema", ...) enables schema inference for the read.
                     Fix: Define the schema explicitly with .schema(StructType(...)).
      17:1  WARNING  cache-without-unpersist  [reliability]
                     .cache() has no matching .unpersist() in the same function or module.
                     Fix: Call .unpersist() on the cached DataFrame when it is no longer needed.
     20:12  ERROR    sql-injection  [security]
                     spark.sql(...) runs a query built with an f-string; values placed into the query text can change what it does.
                     Fix: Keep the query text constant and pass values separately, for example with spark.sql(query, args={...}) or a temporary view.
     20:12  WARNING  select-star  [maintainability]
                     The SQL query uses SELECT *, which reads every column.
                     Fix: List the columns the job needs.
     21:14  WARNING  select-star  [maintainability]
                     The SQL query uses SELECT *, which reads every column.
                     Fix: List the columns the job needs.
     23:10  WARNING  cross-join  [performance]
                     .crossJoin(...) computes a Cartesian product.
                     Fix: Join on a key, or make the cross join intentional and keep one side small.
     24:12  WARNING  cross-join  [performance]
                     .join(..., how="cross") computes a Cartesian product.
                     Fix: Join on a key, or make the cross join intentional and keep one side small.
     27:14  WARNING  withcolumn-in-loop  [performance]
                     withColumn(...) is called inside a loop, so the query plan grows on every iteration.
                     Fix: Build the columns in one .select(...) or .withColumns({...}) call.
      29:4  WARNING  count-emptiness-check  [performance]
                     count() is compared to check whether the DataFrame is empty, which counts every row.
                     Fix: Use df.isEmpty() (Spark 3.3+) or df.limit(1).count() == 0.
      33:2  WARNING  python-udf  [performance]
                     @udf defines a Python UDF, which serializes rows between the JVM and Python.
                     Fix: Use built-in pyspark.sql.functions, or a pandas_udf when Python logic is unavoidable.
      38:1  WARNING  python-udf  [performance]
                     spark.udf.register(...) creates a Python UDF, which serializes rows between the JVM and Python.
                     Fix: Use built-in pyspark.sql.functions, or a pandas_udf when Python logic is unavoidable.
      40:8  ERROR    unbounded-collect  [reliability]
                     .collect() is called without .limit(...) in the call chain, so the whole DataFrame can be pulled to the driver.
                     Fix: Add .limit(n) before collecting, write the result to storage, or aggregate it first.
      42:1  INFO     debug-output  [maintainability]
                     .show() prints debug output.
                     Fix: Remove debug output, or guard it behind a debug flag or logger.
      43:1  INFO     debug-output  [maintainability]
                     .printSchema() prints debug output.
                     Fix: Remove debug output, or guard it behind a debug flag or logger.
      45:1  ERROR    single-partition-write  [performance]
                     .repartition(1) feeds a write, so the output is written by one task as a single file.
                     Fix: Write with a sensible number of partitions, or size the output with spark.sql.adaptive settings or maxRecordsPerFile.
      46:1  INFO     write-without-mode  [reliability]
                     .parquet(...) writes without an explicit .mode(...).
                     Fix: Add .mode("overwrite") or .mode("append") to make the rerun behavior explicit.

Summary: 6 error, 13 warning, 5 info in 1 file, 1 Spark session (0 suppressed)
Result: FAIL (fail-on error)
```

`sparkward demo --clean` prints:

```text
samples/clean_job.py
  No issues found.

Summary: 0 error, 0 warning, 0 info in 1 file, 1 Spark session (0 suppressed)
Result: PASS (fail-on error)
```

## Suppressing findings

Add a comment on the same line as the finding, or on the line above it:

```python
orders.show()  # sparkward: ignore=debug-output
# sparkward: ignore=unbounded-collect,debug-output
rows = orders.collect()
```

`# sparkward: ignore` without a rule list suppresses every rule on that line. `--ignore RULE_ID` suppresses a rule for the whole run; it can be repeated or given a comma-separated list.

## Rules

| Rule | Severity | Category | Description |
| --- | --- | --- | --- |
| syntax-error | error | syntax | The file is not valid Python (or cannot be decoded), so it cannot be analyzed or run. |
| hardcoded-secret | error | security | A password, token, API key or other secret is written as a literal in the code. |
| sql-injection | error | security | spark.sql(...) receives a query built with an f-string, .format(...), % formatting or + concatenation. |
| unbounded-collect | error | reliability | .collect() or .toPandas() is called without .limit(...) in the call chain, so the whole DataFrame can be pulled to the driver and exhaust its memory. |
| single-partition-write | error | performance | .repartition(1) or .coalesce(1) feeds a write, so the whole output is written by one task as a single file. |
| python-udf | warning | performance | A Python UDF (udf(...), @udf or spark.udf.register(...)) moves rows between the JVM and Python and blocks Catalyst optimizations. |
| cross-join | warning | performance | An explicit cross join (.crossJoin(...) or how="cross") multiplies the row counts of both sides. |
| infer-schema | warning | reliability | inferSchema is enabled for a CSV or JSON read, which adds an extra pass over the data and can infer a different schema when the input changes. |
| withcolumn-in-loop | warning | performance | withColumn(...) is called inside a for or while loop, which grows the query plan on every iteration. |
| select-star | warning | maintainability | SELECT * or .select("*") reads every column, including ones the job does not use. |
| cache-without-unpersist | warning | reliability | .cache() or .persist() has no matching .unpersist() in the same function or module, so cached data can hold memory or disk until the application ends. |
| wildcard-functions-import | warning | correctness | from pyspark.sql.functions import * shadows Python built-ins such as min, max, sum, round and abs. |
| count-emptiness-check | warning | performance | count() == 0 or count() > 0 counts every row just to test whether the DataFrame is empty. |
| hardcoded-local-master | warning | portability | SparkSession.builder sets .master("local..."), which pins the job to local mode when it is submitted to a cluster. |
| deprecated-context | warning | compatibility | SparkContext(), SQLContext() or HiveContext() is used instead of SparkSession.builder. |
| missing-app-name | info | metadata | SparkSession.builder is used without .appName(...) or spark.app.name, so the application shows up with a default name. |
| debug-output | info | maintainability | .show() or .printSchema() is left in the job code. |
| missing-spark-stop | info | reliability | The script creates a SparkSession but never calls spark.stop(). |
| write-without-mode | info | reliability | A DataFrame is written without an explicit .mode(...), so the default mode (error) applies and reruns fail when the output already exists. |

## Library use

```python
from sparkward import audit_paths

result = audit_paths(["jobs/"])
for file in result["files"]:
    for finding in file["findings"]:
        print(finding["path"], finding["line"], finding["rule"], finding["message"])
```

## Limits

- The analysis is static and follows names only within one file. DataFrames returned by helper functions, stored in containers, or passed between modules are not tracked, so a `.limit(...)` applied in another function or file is not seen.
- A `.collect()` or `.toPandas()` is treated as bounded only when `.limit(...)` appears in the same call chain or on a name that was assigned from a chain containing `.limit(...)`. Small DataFrames that are safe to collect are still reported.
- SQL injection is reported only when the dynamic expression is passed directly to `spark.sql(...)`. A query assembled earlier and stored in a variable is not traced.
- Secret detection is pattern-based: unusual secret names can be missed, and harmless values assigned to sensitive-looking names can be flagged. Placeholder values such as environment references are ignored.
- Cache matching looks for `.unpersist()` on the same name, or any `.unpersist()` in the same function when the cached DataFrame has no name. A cache released through another reference is still reported.
- Session checks (`.appName(...)`, `spark.stop()`) look at the whole file. A session created in one module and stopped in another is reported as missing `spark.stop()`.
- sparkward does not check Spark configuration files, notebooks stored as `.ipynb`, Scala or Java jobs, or SQL files.

## Development

```bash
pip install -e ".[test]"
ruff check src tests
ruff format --check src tests
pytest --cov --cov-report=term-missing
```

## License

MIT
