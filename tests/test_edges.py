"""Edge cases: encodings, odd syntax shapes and report details."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from pathlib import Path

from helpers import HEAD, rules_for
from sparkward.audit import audit_sources
from sparkward.cli import main


def rules_bytes(data: bytes) -> list[str]:
    return [f["rule"] for f in audit_sources([("job.py", data)])["files"][0]["findings"]]


def test_bom_file():
    data = b"\xef\xbb\xbf" + (HEAD + "df.show()\n").encode()
    assert rules_bytes(data) == ["debug-output"]


def test_latin1_encoding_cookie():
    data = b"# -*- coding: latin-1 -*-\nimport pyspark\n# caf\xe9\ndf.show()\n"
    assert rules_bytes(data) == ["debug-output"]


def test_null_byte_parse_error():
    found = audit_sources([("n.py", b"import pyspark\x00\n")])["files"][0]["findings"]
    assert found[0]["rule"] == "syntax-error"


def test_subscript_in_chain():
    assert "unbounded-collect" in rules_for(HEAD + "rows = dfs[0].collect()\n")
    assert "unbounded-collect" not in rules_for(HEAD + "rows = dfs[0].limit(3).collect()\n")


def test_annotated_assignments():
    src = HEAD + "cached: object = df.cache()\ncached.unpersist()\n"
    assert "cache-without-unpersist" not in rules_for(src)
    src = HEAD + "df.cache().count()\ndf.unpersist()\n"
    assert "cache-without-unpersist" not in rules_for(src)
    src = HEAD + "holder.df = df.cache()\n"
    assert "cache-without-unpersist" in rules_for(src)


def test_spark_detected_by_name_only():
    assert "missing-spark-stop" not in rules_for("sc = SparkContext.getOrCreate()\n")


def test_with_statement_not_session():
    assert rules_for(HEAD + "with open('f') as fh:\n    pass\n") == []


def test_decorator_that_is_not_a_name():
    src = HEAD + "@registry[0]\ndef f():\n    pass\n\n\n@deco_factory(1)\ndef g():\n    pass\n"
    assert "python-udf" not in rules_for(src)


def test_chained_compare_ignored():
    assert "count-emptiness-check" not in rules_for(HEAD + "if 0 == df.count() == 0:\n    pass\n")


def test_register_on_non_udf():
    assert "python-udf" not in rules_for(HEAD + 'spark.catalog.register("x")\n')
    assert "python-udf" not in rules_for(HEAD + 'other.register("x")\n')


def test_show_with_name_argument():
    assert "debug-output" in rules_for(HEAD + "df.show(n)\n")
    assert "debug-output" not in rules_for(HEAD + "df.show(vertical=True, foo=bar())\n")
    assert "debug-output" not in rules_for(HEAD + "df.show(make())\n")


def test_secret_option_without_literal_key():
    assert "hardcoded-secret" not in rules_for(HEAD + 'spark.read.option(key, "v")\n')
    assert "hardcoded-secret" not in rules_for(HEAD + 'spark.conf.set(key, "v")\n')
    assert "hardcoded-secret" not in rules_for(HEAD + "obj.set(key, 'v')\n")


def test_dynamic_sql_shapes():
    assert "sql-injection" in rules_for(HEAD + 'spark.sql("{}" + suffix.format(a))\n')
    assert "sql-injection" in rules_for(HEAD + "spark.sql(prefix % (a,))\n")
    assert "sql-injection" not in rules_for(HEAD + "spark.sql(1 + 2)\n")
    assert "sql-injection" in rules_for(HEAD + 'spark.sql(f"SELECT {a}" + " FROM t")\n')


def test_writer_variable_mode_on_name():
    src = HEAD + 'w = df.write\nw.mode("append")\nw.parquet("o")\n'
    assert "write-without-mode" not in rules_for(src)


def test_builder_attribute_on_other_object():
    assert "missing-app-name" not in rules_for(HEAD + "x = other.builder\n")


def test_streaming_write_not_flagged_for_mode():
    assert "write-without-mode" not in rules_for(
        HEAD + 'df.writeStream.format("console").start()\n'
    )


def test_directory_with_py_directory(tmp_path: Path):
    d = tmp_path / "jobs"
    d.mkdir()
    (d / "weird.py").mkdir()
    (d / "ok.py").write_text("import pyspark\n")
    result = audit_sources_paths([str(d)])
    assert len(result["files"]) == 1


def audit_sources_paths(paths):
    from sparkward.audit import audit_paths

    return audit_paths(paths)


def test_empty_ignore_part():
    out = io.StringIO()
    with redirect_stdout(out):
        assert main(["demo", "--clean", "--ignore", ","]) == 0


def test_markdown_lists_suppressed():
    out = io.StringIO()
    with redirect_stdout(out):
        main(["demo", "--format", "markdown", "--ignore", "debug-output", "--fail-on", "none"])
    assert "Suppressed: 2" in out.getvalue()


def test_duplicate_findings_removed():
    # The same call cannot produce the same finding twice, but de-duplication is harmless.
    assert rules_for(HEAD + "df.show()\n") == ["debug-output"]
