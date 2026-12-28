"""Each rule fires on the code it describes and stays quiet on safe code."""

from __future__ import annotations

import pytest

from helpers import HEAD, findings_for, rules_for
from sparkward.audit import audit_sources, parse_suppressions
from sparkward.rules import RULES
from sparkward.samples import sample_bytes


def test_planted_sample_hits_every_rule_except_syntax_error():
    assert set(rules_for(sample_bytes("planted").decode())) == set(RULES) - {"syntax-error"}


def test_clean_sample_has_no_findings():
    assert rules_for(sample_bytes("clean").decode()) == []


def test_syntax_error_is_reported_not_raised():
    found = findings_for("from pyspark.sql import SparkSession\ndef broken(:\n    pass\n")
    assert [f["rule"] for f in found] == ["syntax-error"]
    assert found[0]["line"] == 2
    assert found[0]["message"].startswith("Syntax error: ")


def test_syntax_error_in_non_spark_file():
    assert rules_for("def (:\n") == ["syntax-error"]


def test_undecodable_file():
    found = audit_sources([("bad.py", b"# coding: utf-8\nx = '\xff\xfe'\n")])["files"][0][
        "findings"
    ]
    assert [f["rule"] for f in found] == ["syntax-error"]
    assert "decode" in found[0]["message"]


def test_unknown_encoding_cookie():
    found = audit_sources([("bad.py", b"# -*- coding: no-such-codec -*-\nx = 1\n")])["files"][0]
    assert [f["rule"] for f in found["findings"]] == ["syntax-error"]


def test_bom_is_stripped():
    src = (
        "\ufeff" + HEAD + 'spark = SparkSession.builder.appName("a").getOrCreate()\nspark.stop()\n'
    )
    result = audit_sources([("job.py", src.encode("utf-8"))])
    assert result["files"][0]["findings"] == []
    assert result["files"][0]["spark_file"] is True


def test_non_spark_files_are_skipped():
    result = audit_sources([("plain.py", b"rows = query.collect()\nframe.show()\n")])["files"][0]
    assert result["findings"] == []
    assert result["spark_file"] is False


@pytest.mark.parametrize(
    "line",
    [
        'DB_PASSWORD = "hunter22"',
        'settings.password = "hunter22"',
        'reader = spark.read.option("password", "hunter22")',
        'reader = spark.read.options(password="hunter22")',
        'spark.conf.set("spark.hadoop.fs.s3a.secret.key", "abcd1234")',
        'df = spark.read.jdbc(url, "t", password="hunter22")',
        'URL = "jdbc:postgresql://db.example.com:5432/app?user=etl&password=hunter22"',
        'URL = "postgresql://etl:hunter22@db.example.com:5432/app"',
    ],
)
def test_hardcoded_secret_detected(line):
    assert "hardcoded-secret" in rules_for(HEAD + line + "\n")


def test_secret_in_dict_subscript_target():
    assert "hardcoded-secret" in rules_for(HEAD + 'conf["api_token"] = "abcd1234"\n')


@pytest.mark.parametrize(
    "line",
    [
        'DB_PASSWORD = os.environ["DB_PASSWORD"]',
        'DB_PASSWORD = "ENVPLACEHOLDER"',
        'DB_PASSWORD = "changeme"',
        'DB_PASSWORD = ""',
        'DB_PASSWORD = "********"',
        'DB_PASSWORD = "<password>"',
        'URL = "jdbc:postgresql://db.example.com:5432/app?user=etl"',
        'URL = "postgresql://etl@db.example.com:5432/app"',
        'URL = "postgresql://etl:ENVPLACEHOLDER@db.example.com/app"',
        'reader = spark.read.option("password", password)',
        'name = "orders"',
        'spark.conf.set("spark.sql.shuffle.partitions", "200")',
        'spark.read.option("header", "true")',
    ],
)
def test_hardcoded_secret_not_flagged(line):
    line = line.replace("ENVPLACEHOLDER", "$" + "{DB_PASSWORD}")
    assert "hardcoded-secret" not in rules_for(HEAD + line + "\n")


def test_aws_access_key_detected():
    key = "AK" + "IA" + "A" * 16
    assert "hardcoded-secret" in rules_for(HEAD + 'KEY = "' + key + '"\n')


@pytest.mark.parametrize(
    "expr",
    [
        'f"SELECT id FROM t WHERE a = {a}"',
        '"SELECT id FROM t WHERE a = {}".format(a)',
        '"SELECT id FROM t WHERE a = %s" % a',
        '"SELECT id FROM t WHERE a = " + a',
        "query.format(a)",
        "query + a",
    ],
)
def test_sql_injection_detected(expr):
    assert "sql-injection" in rules_for(HEAD + "spark.sql(" + expr + ")\n")


@pytest.mark.parametrize(
    "expr",
    [
        '"SELECT id FROM t"',
        '"SELECT id FROM " + "t"',
        '"SELECT id FROM t WHERE a = :a"',
        "query",
        'f"SELECT id FROM t"',
        "build_query()",
    ],
)
def test_sql_injection_not_flagged(expr):
    assert "sql-injection" not in rules_for(HEAD + "spark.sql(" + expr + ")\n")


def test_sql_keyword_argument():
    assert "sql-injection" in rules_for(HEAD + 'spark.sql(sqlQuery=f"SELECT {a}")\n')
    assert rules_for(HEAD + "spark.sql()\n") == []


def test_sql_on_other_objects_is_ignored():
    assert "sql-injection" not in rules_for(HEAD + 'db.sql(f"SELECT {a}")\n')


def test_session_alias_is_tracked():
    src = (
        HEAD
        + 's2 = SparkSession.builder.appName("x").getOrCreate()\n'
        + 's3 = s2\ns3.sql(f"SELECT {a}")\ns2.stop()\n'
    )
    assert "sql-injection" in rules_for(src)


def test_session_parameter_and_attribute():
    src = (
        HEAD + 'def run(spark):\n    spark.sql(f"SELECT {a}")\n    self.spark.sql(f"SELECT {b}")\n'
    )
    assert rules_for(src).count("sql-injection") == 2


@pytest.mark.parametrize(
    "line,flagged",
    [
        ("rows = df.collect()", True),
        ("pdf = df.filter(df.a > 1).toPandas()", True),
        ("rows = df.limit(10).collect()", False),
        ("pdf = df.limit(10).filter(df.a > 1).toPandas()", False),
        ("small = df.limit(5)\nrows = small.collect()", False),
        ("small = df.limit(5)\nsmaller = small.filter('a > 1')\nrows = smaller.collect()", False),
        ("rows = df.collect(extra)", False),
    ],
)
def test_unbounded_collect(line, flagged):
    assert ("unbounded-collect" in rules_for(HEAD + line + "\n")) is flagged


@pytest.mark.parametrize(
    "line,flagged",
    [
        ('df.repartition(1).write.mode("overwrite").parquet("o")', True),
        ('df.coalesce(1).write.mode("append").csv("o")', True),
        ('df.repartition(numPartitions=1).write.mode("append").csv("o")', True),
        ('one = df.coalesce(1)\none.write.mode("append").csv("o")', True),
        ('one = df.coalesce(1)\ntwo = one.filter("a > 1")\ntwo.write.mode("a").csv("o")', True),
        ('df.repartition(8).write.mode("overwrite").parquet("o")', False),
        ("df.repartition(1).count()", False),
        ('df.repartition("id").write.mode("overwrite").parquet("o")', False),
    ],
)
def test_single_partition_write(line, flagged):
    assert ("single-partition-write" in rules_for(HEAD + line + "\n")) is flagged


def test_single_partition_reported_once():
    src = (
        HEAD + 'one = df.coalesce(1)\none.write.mode("a").csv("o")\none.write.mode("a").csv("p")\n'
    )
    assert rules_for(src).count("single-partition-write") == 1


@pytest.mark.parametrize(
    "line,flagged",
    [
        ("f = udf(lambda x: x)", True),
        ("f = F.udf(lambda x: x)", True),
        ('spark.udf.register("f", lambda x: x)', True),
        ("f = pandas_udf(lambda x: x)", False),
        ("f = F.pandas_udf(lambda x: x)", False),
        ("f = other.udf(lambda x: x)", False),
    ],
)
def test_python_udf(line, flagged):
    assert ("python-udf" in rules_for(HEAD + line + "\n")) is flagged


def test_imported_udf_alias():
    src = "from pyspark.sql.functions import udf as make_udf\nf = make_udf(lambda x: x)\n"
    assert "python-udf" in rules_for(src)
    src = "from other import udf\nimport pyspark\nf = udf(lambda x: x)\n"
    assert "python-udf" not in rules_for(src)


def test_udf_decorators():
    src = (
        HEAD
        + "@F.udf\ndef a(x):\n    return x\n\n\n"
        + "@F.pandas_udf('int')\ndef b(x):\n    return x\n\n\n"
        + "@F.udf(returnType='int')\ndef c(x):\n    return x\n"
    )
    assert rules_for(src).count("python-udf") == 2


def test_cross_join():
    assert "cross-join" in rules_for(HEAD + "x = a.crossJoin(b)\n")
    assert "cross-join" in rules_for(HEAD + 'x = a.join(b, "id", "cross")\n')
    assert "cross-join" in rules_for(HEAD + 'x = a.join(b, how="CROSS")\n')
    assert "cross-join" not in rules_for(HEAD + 'x = a.join(b, "id", "left")\n')


@pytest.mark.parametrize(
    "line,flagged",
    [
        ('df = spark.read.option("inferSchema", "true").csv("a.csv")', True),
        ("df = spark.read.option('inferSchema', True).json('a.json')", True),
        ("df = spark.read.options(inferSchema=True).csv('a.csv')", True),
        ("df = spark.read.csv('a.csv', inferSchema=True)", True),
        ("df = spark.read.json('a.json', inferSchema='true')", True),
        ("df = spark.read.load('a.csv', inferSchema=True)", True),
        ("df = spark.read.csv('a.csv', inferSchema=1)", True),
        ('df = spark.read.option("inferSchema", "false").csv("a.csv")', False),
        ("df = spark.read.schema(schema).csv('a.csv')", False),
        ('df = writer.option("inferSchema", "true")', False),
    ],
)
def test_infer_schema(line, flagged):
    assert ("infer-schema" in rules_for(HEAD + line + "\n")) is flagged


def test_withcolumn_in_loop():
    assert "withcolumn-in-loop" in rules_for(
        HEAD + "for c in cols:\n    df = df.withColumn(c, df[c])\n"
    )
    assert "withcolumn-in-loop" in rules_for(
        HEAD + "while cols:\n    df = df.withColumn('a', df.a)\n"
    )
    assert "withcolumn-in-loop" not in rules_for(HEAD + "df = df.withColumn('a', df.a)\n")
    assert "withcolumn-in-loop" not in rules_for(
        HEAD + "for c in [df.withColumn('a', df.a)]:\n    pass\n"
    )
    assert "withcolumn-in-loop" not in rules_for(
        HEAD + "for c in cols:\n    def helper():\n        return df.withColumn(c, df[c])\n"
    )
    assert "withcolumn-in-loop" in rules_for(
        HEAD + "for c in cols:\n    pass\nelse:\n    df = df.withColumn('a', df.a)\n"
    )


def test_select_star():
    assert "select-star" in rules_for(HEAD + 'df.select("*")\n')
    assert "select-star" in rules_for(HEAD + 'df.selectExpr("*")\n')
    assert "select-star" in rules_for(HEAD + 'spark.sql("select distinct * from t")\n')
    assert "select-star" in rules_for(HEAD + 'spark.sql("SELECT t.* FROM t")\n')
    assert "select-star" not in rules_for(HEAD + 'spark.sql("SELECT count(*) FROM t")\n')
    assert "select-star" not in rules_for(HEAD + 'df.select("a")\n')


def test_cache_without_unpersist():
    assert "cache-without-unpersist" in rules_for(HEAD + "df.cache()\n")
    assert "cache-without-unpersist" in rules_for(HEAD + "c = df.persist()\n")
    assert "cache-without-unpersist" not in rules_for(HEAD + "df.cache()\ndf.unpersist()\n")
    assert "cache-without-unpersist" not in rules_for(HEAD + "c = df.cache()\nc.unpersist()\n")
    assert "cache-without-unpersist" not in rules_for(HEAD + "df.cache().count()\ndf.unpersist()\n")
    assert "cache-without-unpersist" in rules_for(
        HEAD + "a = df.cache()\nb = other.cache()\na.unpersist()\n"
    )
    assert "cache-without-unpersist" not in rules_for(
        HEAD + "def f():\n    df.cache()\n    df.unpersist()\n"
    )
    assert "cache-without-unpersist" not in rules_for(HEAD + "df.cache().unpersist()\n")


def test_wildcard_import():
    assert "wildcard-functions-import" in rules_for("from pyspark.sql.functions import *\n")
    assert "wildcard-functions-import" not in rules_for("from pyspark.sql import functions as F\n")


@pytest.mark.parametrize(
    "cond,flagged",
    [
        ("df.count() == 0", True),
        ("df.count() > 0", True),
        ("df.count() != 0", True),
        ("df.count() >= 1", True),
        ("df.count() < 1", True),
        ("df.count() <= 0", True),
        ("0 == df.count()", True),
        ("0 < df.count()", True),
        ("1 <= df.count()", True),
        ("df.count() == 5", False),
        ("df.count() > 10", False),
        ("df.isEmpty()", False),
        ("df.count() == n", False),
    ],
)
def test_count_emptiness(cond, flagged):
    assert ("count-emptiness-check" in rules_for(HEAD + "if " + cond + ":\n    pass\n")) is flagged


def test_local_master():
    tail = "spark.stop()\n"
    assert "hardcoded-local-master" in rules_for(
        HEAD + 'spark = SparkSession.builder.master("local[*]").appName("a").getOrCreate()\n' + tail
    )
    assert "hardcoded-local-master" in rules_for(
        HEAD
        + 'b = SparkSession.builder\nspark = b.master("local").appName("a").getOrCreate()\n'
        + tail
    )
    assert "hardcoded-local-master" not in rules_for(
        HEAD + 'spark = SparkSession.builder.master("yarn").appName("a").getOrCreate()\n' + tail
    )
    assert "hardcoded-local-master" not in rules_for(
        HEAD + 'spark = SparkSession.builder.master(mode).appName("a").getOrCreate()\n' + tail
    )
    assert "hardcoded-local-master" not in rules_for(HEAD + 'other.master("local")\n')


def test_deprecated_context():
    assert "deprecated-context" in rules_for(HEAD + "sc = SparkContext()\n")
    assert "deprecated-context" in rules_for(
        "from pyspark.sql import SQLContext\nx = SQLContext(sc)\n"
    )
    assert "deprecated-context" in rules_for(
        "import pyspark.sql\nx = pyspark.sql.HiveContext(sc)\n"
    )
    assert "deprecated-context" not in rules_for(HEAD + "x = lib.SQLContext(sc)\n")


def test_missing_app_name():
    assert "missing-app-name" in rules_for(
        HEAD + "spark = SparkSession.builder.getOrCreate()\nspark.stop()\n"
    )
    assert "missing-app-name" not in rules_for(
        HEAD + 'spark = SparkSession.builder.appName("a").getOrCreate()\nspark.stop()\n'
    )
    assert "missing-app-name" not in rules_for(
        HEAD
        + 'spark = SparkSession.builder.config("spark.app.name", "a").getOrCreate()\nspark.stop()\n'
    )


def test_debug_output():
    assert (
        rules_for(HEAD + "df.show()\ndf.show(5, False)\ndf.printSchema()\n").count("debug-output")
        == 3
    )
    assert "debug-output" not in rules_for(HEAD + 'menu.show("main")\n')
    assert "debug-output" not in rules_for(HEAD + "df.printSchema(1)\n")
    assert "debug-output" not in rules_for(HEAD + "df.show(1, 2, 3, 4)\n")


def test_missing_stop():
    assert "missing-spark-stop" in rules_for(
        HEAD + 'spark = SparkSession.builder.appName("a").getOrCreate()\n'
    )
    assert "missing-spark-stop" not in rules_for(
        HEAD + 'spark = SparkSession.builder.appName("a").getOrCreate()\nspark.stop()\n'
    )
    assert "missing-spark-stop" in rules_for(HEAD + "spark = SparkSession(sc)\n")
    assert "missing-spark-stop" not in rules_for(HEAD + "df = 1\n")


def test_session_in_with_statement():
    src = HEAD + 'with SparkSession.builder.appName("a").getOrCreate() as s:\n    pass\ns.stop()\n'
    assert "missing-spark-stop" not in rules_for(src)


@pytest.mark.parametrize(
    "line,flagged",
    [
        ('df.write.parquet("o")', True),
        ('df.write.format("delta").save("o")', True),
        ('df.write.saveAsTable("t")', True),
        ('df.write.mode("overwrite").parquet("o")', False),
        ('w = df.write\nw.parquet("o")', True),
        ('w = df.write\nw.mode("append").parquet("o")', False),
        ('w = df.write\nw2 = w.mode("append")\nw2.parquet("o")', False),
        ('df.write.insertInto("t")', False),
        ('df.read.parquet("o")', False),
    ],
)
def test_write_without_mode(line, flagged):
    assert ("write-without-mode" in rules_for(HEAD + line + "\n")) is flagged


def test_inline_suppression_same_line_and_above():
    src = (
        HEAD
        + "df.show()  # sparkward: ignore=debug-output\n"
        + "# sparkward: ignore=debug-output\ndf.printSchema()\n"
    )
    assert "debug-output" not in rules_for(src)


def test_inline_suppression_list_and_all():
    assert "debug-output" not in rules_for(
        HEAD + "df.show()  # sparkward: ignore=debug-output, select-star\n"
    )
    assert rules_for(HEAD + "df.show()  # sparkward: ignore\n") == []
    assert "debug-output" in rules_for(HEAD + "df.show()  # sparkward: ignore=select-star\n")
    # An empty list means every rule, like a bare "ignore".
    assert rules_for(HEAD + "df.show()  # sparkward: ignore=\n") == []


def test_ignore_argument():
    assert "debug-output" not in rules_for(HEAD + "df.show()\n", {"debug-output"})


def test_suppression_recorded():
    src = HEAD + "df.show()  # sparkward: ignore=debug-output\n"
    f = audit_sources([("job.py", src.encode())])["files"][0]
    assert f["suppressed"][0]["suppressed_by"] == "inline comment on line 3"
    f = audit_sources([("job.py", src.encode())], {"debug-output"})["files"][0]
    assert f["suppressed"][0]["suppressed_by"] == "--ignore"


def test_suppression_parser():
    assert parse_suppressions("x = 1  # sparkward: ignore=a, b\n")[1] == [{"a", "b"}]
    assert parse_suppressions("x = 1  # sparkward: ignore\n")[1] == [None]
    assert parse_suppressions("x = 'unterminated\n") == {}
    assert parse_suppressions("x = '# sparkward: ignore'\n") == {}
