"""Static checks for PySpark code, built on Python's ast module.

Files are parsed, never imported or executed, so PySpark and Java are not needed.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass, field

from .rules import RULES

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "env", "__pycache__", ".tox",
    ".mypy_cache", ".ruff_cache", ".pytest_cache", "site-packages",
}  # fmt: skip

FUNC_NODES = (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)
LOOP_NODES = (ast.For, ast.AsyncFor, ast.While)

WRITE_METHODS = {
    "save", "saveAsTable", "insertInto", "parquet", "csv", "json", "orc", "text", "jdbc",
}  # fmt: skip
WRITE_ATTRS = {"write", "writeStream"}

SECRET_WORDS = (
    "password", "passwd", "pwd", "secret", "token", "api_key", "apikey", "api-key",
    "access_key", "accesskey", "private_key", "credential", "auth_key",
)  # fmt: skip
PLACEHOLDERS = {
    "", "none", "null", "changeme", "change_me", "password", "secret", "todo", "xxx",
    "redacted", "example", "placeholder", "your_password", "your-password",
}  # fmt: skip
ENV_PREFIXES = ("$" + "{", "{{", "<", "$", "%(", "{")

URL_CRED = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^/\s:@]+:([^/\s@]+)@")
JDBC_PASSWORD = re.compile(r"(?i)[;?&]password=([^;&\s]+)")
AWS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
SELECT_STAR = re.compile(r"(?is)\bselect\s+(?:distinct\s+|all\s+)?(?:\*|[A-Za-z_]\w*\.\*)")

LEGACY_CONTEXTS = {"SparkContext", "SQLContext", "HiveContext"}
SPARK_SESSION_NAMES = {"spark", "session", "spark_session", "sparksession"}
UDF_MODULES = {"F", "f", "sf", "sql_functions", "functions", "sqlf"}


class InputError(Exception):
    """Bad input path."""


def finding(rule: str, path: str, line: int, column: int, message: str) -> dict:
    meta = RULES[rule]
    return {
        "rule": rule,
        "severity": meta["severity"],
        "category": meta["category"],
        "path": path,
        "line": line,
        "column": column,
        "message": message,
        "fix": meta["fix"],
    }


def callee_name(func: ast.AST) -> str:
    """Dotted name of a call target, e.g. 'spark.udf.register'."""
    parts: list[str] = []
    while isinstance(func, ast.Attribute):
        parts.append(func.attr)
        func = func.value
    if isinstance(func, ast.Name):
        parts.append(func.id)
    return ".".join(reversed(parts))


def _pos(node: ast.AST) -> tuple[int, int]:
    return getattr(node, "lineno", 1), getattr(node, "col_offset", 0) + 1


def _str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _kw(call: ast.Call, name: str) -> ast.AST | None:
    for k in call.keywords:
        if k.arg == name:
            return k.value
    return None


def _truthy(node: ast.AST | None) -> bool:
    if isinstance(node, ast.Constant):
        v = node.value
        if isinstance(v, bool):
            return v
        if isinstance(v, str):
            return v.strip().lower() in {"true", "1", "yes"}
        if isinstance(v, int):
            return v == 1
    return False


def _int_is(node: ast.AST | None, n: int) -> bool:
    return (
        isinstance(node, ast.Constant)
        and isinstance(node.value, int)
        and not isinstance(node.value, bool)
        and node.value == n
    )


def _sensitive_name(name: str) -> bool:
    low = name.lower()
    return any(w in low for w in SECRET_WORDS)


def _real_secret(value: str) -> bool:
    v = value.strip()
    if v.lower() in PLACEHOLDERS:
        return False
    if v.startswith(ENV_PREFIXES):
        return False
    if set(v) <= {"*", "x", "X", "-"}:
        return False
    return len(v) >= 3


@dataclass
class FileResult:
    path: str
    source: str
    findings: list[dict] = field(default_factory=list)
    sessions: int = 0
    is_spark: bool = False


class Analyzer:
    def __init__(self, path: str, source: str, tree: ast.Module) -> None:
        self.path = path
        self.source = source
        self.tree = tree
        self.result = FileResult(path, source)
        self.parents: dict[ast.AST, ast.AST] = {}
        for parent in ast.walk(tree):
            for child in ast.iter_child_nodes(parent):
                self.parents[child] = parent
        self.nodes: list[ast.AST] = list(ast.walk(tree))
        self.aliases: dict[str, str] = {}
        self.spark_names: set[str] = set(SPARK_SESSION_NAMES)
        self.builder_names: set[str] = set()
        self.writer_names: set[str] = set()
        self.single_names: dict[str, ast.Call] = {}
        self.limited_names: set[str] = set()
        self.cached_name_of: dict[int, str] = {}
        self.unpersisted_names: set[str] = set()
        self.cache_calls: list[ast.Call] = []
        self.session_nodes: list[ast.Call] = []
        self.stopped = False
        self.flagged_single: set[int] = set()
        self.decorator_calls: set[int] = {
            id(d) for d in self.nodes if isinstance(d, ast.Call) and self._is_decorator(d)
        }

    # -- helpers -----------------------------------------------------------------------

    def add(self, rule: str, node: ast.AST, message: str) -> None:
        line, col = _pos(node)
        self.result.findings.append(finding(rule, self.path, line, col, message))

    def resolve(self, name: str) -> str:
        head, _, rest = name.partition(".")
        if head in self.aliases:
            base = self.aliases[head]
            return f"{base}.{rest}" if rest else base
        return name

    def ancestors(self, node: ast.AST):
        cur = self.parents.get(node)
        while cur is not None:
            yield cur
            cur = self.parents.get(cur)

    def scope_of(self, node: ast.AST) -> ast.AST:
        for anc in self.ancestors(node):
            if isinstance(anc, FUNC_NODES):
                return anc
        return self.tree

    @staticmethod
    def method_of(call: ast.AST) -> str | None:
        if isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute):
            return call.func.attr
        return None

    def chain(self, node: ast.AST) -> list[tuple[str, ast.Call | None]]:
        """(attribute, call or None) pairs below *node*, nearest first."""
        out: list[tuple[str, ast.Call | None]] = []
        cur: ast.AST | None = node
        while cur is not None:
            if isinstance(cur, ast.Call):
                cur = cur.func
            elif isinstance(cur, ast.Attribute):
                parent = self.parents.get(cur)
                call = parent if isinstance(parent, ast.Call) and parent.func is cur else None
                out.append((cur.attr, call))
                cur = cur.value
            elif isinstance(cur, ast.Subscript):
                cur = cur.value
            else:
                break
        return out

    def chain_root(self, node: ast.AST) -> ast.AST:
        cur: ast.AST = node
        while True:
            if isinstance(cur, ast.Call):
                cur = cur.func
            elif isinstance(cur, (ast.Attribute, ast.Subscript)):
                cur = cur.value
            else:
                return cur

    def chain_names(self, node: ast.AST) -> list[str]:
        return [n for n, _ in self.chain(node)]

    def assigned_name(self, node: ast.AST) -> str | None:
        """Simple name that the whole expression containing *node* is assigned to."""
        cur: ast.AST = node
        while True:
            parent = self.parents.get(cur)
            if parent is None:
                return None
            if isinstance(parent, (ast.Attribute, ast.Subscript)) and parent.value is cur:
                cur = parent
            elif isinstance(parent, ast.Call) and parent.func is cur:
                cur = parent
            elif isinstance(parent, ast.Assign) and len(parent.targets) == 1:
                t = parent.targets[0]
                return t.id if isinstance(t, ast.Name) else None
            elif isinstance(parent, ast.AnnAssign) and isinstance(parent.target, ast.Name):
                return parent.target.id
            else:
                return None

    def is_builder_expr(self, node: ast.AST) -> bool:
        if "builder" in self.chain_names(node):
            root = self.chain_root(node)
            base = callee_name(root)
            return base.split(".")[-1] == "SparkSession" or self.resolve(base).endswith(
                "SparkSession"
            )
        root = self.chain_root(node)
        return isinstance(root, ast.Name) and root.id in self.builder_names

    def is_session_expr(self, node: ast.AST) -> bool:
        if not isinstance(node, ast.Call):
            return False
        if self.method_of(node) == "getOrCreate" and self.is_builder_expr(node):
            return True
        if isinstance(node.func, ast.Name):
            return self.resolve(node.func.id) == "pyspark.sql.SparkSession" or (
                node.func.id == "SparkSession" and node.func.id not in self.aliases
            )
        return False

    def is_spark_receiver(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Name):
            return node.id in self.spark_names
        if isinstance(node, ast.Attribute):
            return node.attr in SPARK_SESSION_NAMES
        return False

    def in_reader(self, call: ast.Call) -> bool:
        names = self.chain_names(call.func.value)  # type: ignore[union-attr]
        return "read" in names or "readStream" in names

    # -- setup -------------------------------------------------------------------------

    def collect_imports(self) -> None:
        for node in self.nodes:
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
                    elif "." not in a.name:
                        self.aliases.setdefault(a.name, a.name)
            elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
                for a in node.names:
                    self.aliases[a.asname or a.name] = node.module + "." + a.name

    def detect_spark(self) -> bool:
        for node in self.nodes:
            if isinstance(node, ast.Import) and any(
                a.name.split(".")[0] == "pyspark" for a in node.names
            ):
                return True
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.split(".")[0] == "pyspark":
                    return True
            if isinstance(node, ast.Name) and node.id in LEGACY_CONTEXTS | {"SparkSession"}:
                return True
        return False

    def collect_bindings(self) -> None:
        changed = True
        rounds = 0
        while changed and rounds < 5:
            changed = False
            rounds += 1
            for node in self.nodes:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = node.args
                    for a in args.posonlyargs + args.args + args.kwonlyargs:
                        if a.arg in SPARK_SESSION_NAMES or a.arg.endswith("_spark"):
                            self.spark_names.add(a.arg)
                    continue
                if isinstance(node, ast.withitem):
                    if isinstance(node.optional_vars, ast.Name) and self.is_session_expr(
                        node.context_expr
                    ):
                        self.spark_names.add(node.optional_vars.id)
                    continue
                if not isinstance(node, (ast.Assign, ast.AnnAssign)) or node.value is None:
                    continue
                value = node.value
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                names = [t.id for t in targets if isinstance(t, ast.Name)]
                if not names:
                    continue
                root = self.chain_root(value)
                root_name = root.id if isinstance(root, ast.Name) else None
                if self.is_session_expr(value) or (
                    root_name in self.spark_names and isinstance(value, ast.Name)
                ):
                    before = len(self.spark_names)
                    self.spark_names.update(names)
                    changed |= len(self.spark_names) != before
                if self.is_builder_expr(value) and not (
                    isinstance(value, ast.Call) and self.method_of(value) == "getOrCreate"
                ):
                    before = len(self.builder_names)
                    self.builder_names.update(names)
                    changed |= len(self.builder_names) != before
                if (
                    isinstance(value, ast.Attribute)
                    and value.attr in WRITE_ATTRS
                    or root_name in self.writer_names
                    and any(n in WRITE_ATTRS for n in self.chain_names(value))
                ):
                    self.writer_names.update(names)
                if isinstance(value, ast.Call) and self.is_single_partition(value):
                    for n in names:
                        self.single_names[n] = value
                elif root_name in self.single_names and not self._has_action(value):
                    for n in names:
                        self.single_names[n] = self.single_names[root_name]
                chain = self.chain_names(value)
                if "limit" in chain or root_name in self.limited_names:
                    self.limited_names.update(names)
                if isinstance(value, ast.Call) and self.method_of(value) in {"cache", "persist"}:
                    for n in names:
                        self.cached_name_of[id(value)] = n

    def _has_action(self, node: ast.AST) -> bool:
        names = self.chain_names(node)
        return any(n in WRITE_ATTRS for n in names)

    # -- run ---------------------------------------------------------------------------

    def run(self) -> FileResult:
        self.collect_imports()
        self.result.is_spark = self.detect_spark()
        if not self.result.is_spark:
            return self.result
        self.collect_bindings()
        for node in self.nodes:
            if isinstance(node, ast.Call):
                self.check_call(node)
            elif isinstance(node, ast.ImportFrom):
                self.check_import_from(node)
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                self.check_assignment(node)
            elif isinstance(node, ast.Compare):
                self.check_compare(node)
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.check_string(node)
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                self.check_decorators(node)
        self.check_sessions()
        self.check_caches()
        return self.result

    # -- checks ------------------------------------------------------------------------

    def check_import_from(self, node: ast.ImportFrom) -> None:
        if node.module == "pyspark.sql.functions" and any(a.name == "*" for a in node.names):
            self.add(
                "wildcard-functions-import",
                node,
                "from pyspark.sql.functions import * shadows Python built-ins such as min, "
                "max, sum, round and abs.",
            )

    def check_decorators(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        for dec in node.decorator_list:
            target = dec.func if isinstance(dec, ast.Call) else dec
            name = callee_name(target)
            if not name:
                continue
            resolved = self.resolve(name)
            if resolved.endswith("pandas_udf"):
                continue
            head = name.split(".")[0]
            is_udf = (
                resolved == "pyspark.sql.functions.udf"
                or (resolved == "udf" and name == "udf")
                or (
                    name.endswith(".udf")
                    and (resolved.startswith("pyspark.sql") or head in UDF_MODULES)
                )
            )
            if is_udf:
                self.add(
                    "python-udf",
                    dec,
                    "@" + name + " defines a Python UDF, which serializes rows between the "
                    "JVM and Python.",
                )

    def check_assignment(self, node: ast.Assign | ast.AnnAssign) -> None:
        text = _str(node.value)
        if text is None or not _real_secret(text):
            return
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        for t in targets:
            name = None
            if isinstance(t, ast.Name):
                name = t.id
            elif isinstance(t, ast.Attribute):
                name = t.attr
            elif isinstance(t, ast.Subscript):
                name = _str(t.slice)
            if name and _sensitive_name(name):
                self.add("hardcoded-secret", node, name + " is assigned a hardcoded secret.")
                return

    def check_string(self, node: ast.Constant) -> None:
        text = node.value
        m = URL_CRED.search(text)
        if m and _real_secret(m.group(1)):
            self.add(
                "hardcoded-secret", node, "A URL with an embedded password is written in the file."
            )
            return
        m = JDBC_PASSWORD.search(text)
        if m and _real_secret(m.group(1)):
            self.add(
                "hardcoded-secret",
                node,
                "A JDBC URL with an embedded password is written in the file.",
            )
            return
        if AWS_KEY.search(text):
            self.add("hardcoded-secret", node, "An AWS access key id is written in the file.")

    def check_compare(self, node: ast.Compare) -> None:
        if len(node.ops) != 1:
            return
        op = node.ops[0]
        left, right = node.left, node.comparators[0]
        flip = {
            ast.Lt: ast.Gt(), ast.Gt: ast.Lt(), ast.LtE: ast.GtE(), ast.GtE: ast.LtE(),
            ast.Eq: ast.Eq(), ast.NotEq: ast.NotEq(),
        }  # fmt: skip
        candidates = [(left, right, op), (right, left, flip.get(type(op), op))]
        for a, b, o in candidates:
            if not (
                isinstance(a, ast.Call)
                and self.method_of(a) == "count"
                and not a.args
                and not a.keywords
            ):
                continue
            hit = (
                (isinstance(o, (ast.Eq, ast.LtE)) and _int_is(b, 0))
                or (isinstance(o, ast.Lt) and _int_is(b, 1))
                or (isinstance(o, ast.Gt) and _int_is(b, 0))
                or (isinstance(o, ast.GtE) and _int_is(b, 1))
                or (isinstance(o, ast.NotEq) and _int_is(b, 0))
            )
            if hit:
                self.add(
                    "count-emptiness-check",
                    node,
                    "count() is compared to check whether the DataFrame is empty, which "
                    "counts every row.",
                )
                return

    def is_single_partition(self, call: ast.Call) -> bool:
        if self.method_of(call) not in {"repartition", "coalesce"}:
            return False
        first = call.args[0] if call.args else _kw(call, "numPartitions")
        return _int_is(first, 1)

    def is_python_udf_call(self, node: ast.Call) -> bool:
        func = node.func
        if isinstance(func, ast.Name):
            resolved = self.aliases.get(func.id)
            if resolved is not None:
                return resolved == "pyspark.sql.functions.udf"
            return func.id == "udf"
        if isinstance(func, ast.Attribute):
            if func.attr == "udf":
                base = callee_name(func.value)
                return self.resolve(base).startswith("pyspark.sql") or base in UDF_MODULES
            if func.attr == "register":
                inner = func.value
                if isinstance(inner, ast.Attribute) and inner.attr == "udf":
                    return self.is_spark_receiver(inner.value)
        return False

    def _is_decorator(self, call: ast.Call) -> bool:
        parent = self.parents.get(call)
        return isinstance(parent, (ast.FunctionDef, ast.AsyncFunctionDef)) and any(
            d is call for d in parent.decorator_list
        )

    def check_call(self, node: ast.Call) -> None:
        if id(node) not in self.decorator_calls and self.is_python_udf_call(node):
            self.add(
                "python-udf",
                node,
                callee_name(node.func) + "(...) creates a Python UDF, which serializes rows "
                "between the JVM and Python.",
            )
        short = callee_name(node.func).split(".")[-1]
        if short in LEGACY_CONTEXTS and isinstance(node.func, (ast.Name, ast.Attribute)):
            full = callee_name(node.func)
            resolved = self.resolve(full)
            if resolved.startswith("pyspark.") or (
                isinstance(node.func, ast.Name) and full not in self.aliases
            ):
                self.add(
                    "deprecated-context",
                    node,
                    short + "() is used; SparkSession.builder is the supported entry point.",
                )

        method = self.method_of(node)
        if method is None:
            if isinstance(node.func, ast.Name) and self.is_session_expr(node):
                self.result.sessions += 1
                self.session_nodes.append(node)
            return
        receiver = node.func.value  # type: ignore[union-attr]

        if method == "sql" and self.is_spark_receiver(receiver):
            self.check_sql(node)
        if method in {"collect", "toPandas"} and not node.args and not node.keywords:
            names = self.chain_names(receiver)
            root = self.chain_root(receiver)
            limited = "limit" in names or (
                isinstance(root, ast.Name) and root.id in self.limited_names
            )
            if not limited:
                self.add(
                    "unbounded-collect",
                    node,
                    "." + method + "() is called without .limit(...) in the call chain, so the "
                    "whole DataFrame can be pulled to the driver.",
                )
        if method == "crossJoin":
            self.add("cross-join", node, ".crossJoin(...) computes a Cartesian product.")
        if method == "join":
            how = _kw(node, "how")
            if how is None and len(node.args) >= 3:
                how = node.args[2]
            if (_str(how) or "").lower().replace("_", "") == "cross":
                self.add(
                    "cross-join", node, '.join(..., how="cross") computes a Cartesian product.'
                )
        if method in {"option", "options"}:
            self.check_options(node, method)
        if method in {"csv", "json", "load"} and self.in_reader(node):
            if _truthy(_kw(node, "inferSchema")):
                self.add(
                    "infer-schema",
                    node,
                    "." + method + "(..., inferSchema=True) adds an extra pass and infers a "
                    "fragile schema.",
                )
        if method == "withColumn" and self.in_loop(node):
            self.add(
                "withcolumn-in-loop",
                node,
                "withColumn(...) is called inside a loop, so the query plan grows on every "
                "iteration.",
            )
        if method in {"select", "selectExpr"} and any(_str(a) == "*" for a in node.args):
            self.add("select-star", node, "." + method + '("*") selects every column.')
        if method in {"cache", "persist"} and not node.args:
            self.cache_calls.append(node)
        if method == "unpersist":
            if isinstance(receiver, ast.Name):
                self.unpersisted_names.add(receiver.id)
        if method == "master" and node.args and self.is_builder_expr(receiver):
            m = _str(node.args[0])
            if m is not None and m.strip().lower().startswith("local"):
                self.add(
                    "hardcoded-local-master",
                    node,
                    '.master("' + m + '") pins the session to local mode.',
                )
        if method == "show" and self.is_show_call(node):
            self.add("debug-output", node, ".show() prints debug output.")
        if method == "printSchema" and not node.args:
            self.add("debug-output", node, ".printSchema() prints debug output.")
        if method in WRITE_METHODS and self.is_write_action(node):
            self.check_write(node)
        if method == "stop" and not node.args:
            self.stopped = True
        if method == "getOrCreate" and self.is_builder_expr(node):
            self.result.sessions += 1
            self.session_nodes.append(node)
        elif isinstance(node.func, ast.Name) and self.is_session_expr(node):
            self.result.sessions += 1
            self.session_nodes.append(node)
        self.check_secret_call(node, method)

    def is_show_call(self, node: ast.Call) -> bool:
        if len(node.args) > 3:
            return False
        for a in node.args:
            if not isinstance(a, ast.Constant) or isinstance(a.value, str):
                if not isinstance(a, ast.Name):
                    return False
        return all(k.arg in {"n", "truncate", "vertical"} for k in node.keywords)

    def in_loop(self, node: ast.AST) -> bool:
        child: ast.AST = node
        for anc in self.ancestors(node):
            if isinstance(anc, FUNC_NODES):
                return False
            if isinstance(anc, LOOP_NODES):
                body = list(anc.body) + list(anc.orelse)
                if any(child is s for s in body):
                    return True
            child = anc
        return False

    def check_options(self, node: ast.Call, method: str) -> None:
        if not self.in_reader(node):
            return
        if method == "option" and node.args:
            key = _str(node.args[0])
            val = node.args[1] if len(node.args) > 1 else None
            if key and key.lower() == "inferschema" and _truthy(val):
                self.add(
                    "infer-schema",
                    node,
                    '.option("inferSchema", ...) enables schema inference for the read.',
                )
        if method == "options":
            if _truthy(_kw(node, "inferSchema")):
                self.add(
                    "infer-schema", node, ".options(inferSchema=...) enables schema inference."
                )

    def check_secret_call(self, node: ast.Call, method: str) -> None:
        pairs: list[tuple[str, ast.AST | None]] = []
        if method in {"option", "config"} and node.args:
            key = _str(node.args[0])
            if key:
                pairs.append((key, node.args[1] if len(node.args) > 1 else None))
        if method == "set" and isinstance(node.func, ast.Attribute):
            inner = node.func.value
            if isinstance(inner, ast.Attribute) and inner.attr == "conf" and node.args:
                key = _str(node.args[0])
                if key:
                    pairs.append((key, node.args[1] if len(node.args) > 1 else None))
        if method == "options":
            pairs.extend((k.arg, k.value) for k in node.keywords if k.arg)
        for k in node.keywords:
            if k.arg and method in {"jdbc", "read"} and _sensitive_name(k.arg):
                pairs.append((k.arg, k.value))
        for key, val in pairs:
            text = _str(val)
            if _sensitive_name(key) and text is not None and _real_secret(text):
                self.add(
                    "hardcoded-secret",
                    node,
                    "." + method + '(...) sets "' + key + '" to a hardcoded secret.',
                )

    def is_literal_string(self, node: ast.AST) -> bool:
        if _str(node) is not None:
            return True
        if isinstance(node, ast.JoinedStr):
            return all(isinstance(v, ast.Constant) for v in node.values)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return self.is_literal_string(node.left) and self.is_literal_string(node.right)
        return False

    def is_stringish(self, node: ast.AST) -> bool:
        if self.is_literal_string(node) or isinstance(node, (ast.JoinedStr, ast.Name)):
            return True
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            return node.func.attr in {"format", "join"}
        if isinstance(node, ast.BinOp):
            return isinstance(node.op, (ast.Add, ast.Mod))
        return False

    def dynamic_sql_kind(self, arg: ast.AST) -> str | None:
        if isinstance(arg, ast.JoinedStr):
            if any(isinstance(v, ast.FormattedValue) for v in arg.values):
                return "an f-string"
            return None
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
            if arg.func.attr == "format" and self.is_stringish(arg.func.value):
                return ".format(...)"
        if isinstance(arg, ast.BinOp):
            if isinstance(arg.op, ast.Mod) and self.is_stringish(arg.left):
                return "% formatting"
            if isinstance(arg.op, ast.Add) and (
                self.is_stringish(arg.left) or self.is_stringish(arg.right)
            ):
                if not self.is_literal_string(arg):
                    return "+ concatenation"
        return None

    def sql_literal_text(self, arg: ast.AST) -> str:
        if _str(arg) is not None:
            return _str(arg) or ""
        if isinstance(arg, ast.JoinedStr):
            return "".join(
                v.value
                for v in arg.values
                if isinstance(v, ast.Constant) and isinstance(v.value, str)
            )
        if isinstance(arg, ast.BinOp):
            return self.sql_literal_text(arg.left) + " " + self.sql_literal_text(arg.right)
        if isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute):
            if arg.func.attr == "format":
                return self.sql_literal_text(arg.func.value)
        return ""

    def check_sql(self, node: ast.Call) -> None:
        arg = node.args[0] if node.args else _kw(node, "sqlQuery")
        if arg is None:
            return
        kind = self.dynamic_sql_kind(arg)
        if kind:
            self.add(
                "sql-injection",
                node,
                "spark.sql(...) runs a query built with " + kind + "; values placed into the "
                "query text can change what it does.",
            )
        if SELECT_STAR.search(self.sql_literal_text(arg)):
            self.add("select-star", node, "The SQL query uses SELECT *, which reads every column.")

    def is_write_action(self, node: ast.Call) -> bool:
        names = self.chain_names(node.func.value)  # type: ignore[union-attr]
        root = self.chain_root(node.func.value)  # type: ignore[union-attr]
        if any(n in WRITE_ATTRS for n in names):
            return True
        return isinstance(root, ast.Name) and root.id in self.writer_names

    def name_gets_mode(self, name: str) -> bool:
        for n in self.nodes:
            if isinstance(n, ast.Call) and self.method_of(n) == "mode":
                recv = n.func.value  # type: ignore[union-attr]
                if isinstance(recv, ast.Name) and recv.id == name:
                    return True
            if isinstance(n, (ast.Assign, ast.AnnAssign)) and n.value is not None:
                root = self.chain_root(n.value)
                if isinstance(root, ast.Name) and root.id == name:
                    if "mode" in self.chain_names(n.value):
                        return True
        return False

    def check_write(self, node: ast.Call) -> None:
        below = self.chain(node.func.value)  # type: ignore[union-attr]
        names = [n for n, _ in below]
        root = self.chain_root(node.func.value)  # type: ignore[union-attr]
        method = self.method_of(node)
        has_mode = "mode" in names
        if not has_mode and isinstance(root, ast.Name) and root.id in self.writer_names:
            has_mode = self.name_gets_mode(root.id)
        streaming = "writeStream" in names
        if not has_mode and method != "insertInto" and not streaming:
            self.add(
                "write-without-mode",
                node,
                "." + str(method) + "(...) writes without an explicit .mode(...).",
            )
        single: ast.Call | None = None
        for _, c in below:
            if c is not None and self.is_single_partition(c):
                single = c
        if single is None and isinstance(root, ast.Name) and root.id in self.single_names:
            single = self.single_names[root.id]
        if single is not None and id(single) not in self.flagged_single:
            self.flagged_single.add(id(single))
            self.add(
                "single-partition-write",
                single,
                "." + str(self.method_of(single)) + "(1) feeds a write, so the output is "
                "written by one task as a single file.",
            )

    def check_sessions(self) -> None:
        builders = []
        for n in self.nodes:
            if isinstance(n, ast.Attribute) and n.attr == "builder":
                base = callee_name(n.value)
                if base.split(".")[-1] == "SparkSession" or self.resolve(base).endswith(
                    "SparkSession"
                ):
                    builders.append(n)
        if builders:
            has_name = False
            for n in self.nodes:
                if isinstance(n, ast.Call) and self.method_of(n) == "appName":
                    has_name = True
                if (
                    isinstance(n, ast.Call)
                    and self.method_of(n) in {"config", "set"}
                    and n.args
                    and _str(n.args[0]) == "spark.app.name"
                ):
                    has_name = True
            if not has_name:
                self.add(
                    "missing-app-name",
                    builders[0],
                    "SparkSession.builder is used without .appName(...) or spark.app.name.",
                )
        if self.session_nodes and not self.stopped:
            first = min(self.session_nodes, key=_pos)
            self.add(
                "missing-spark-stop",
                first,
                "This file creates a SparkSession but never calls spark.stop().",
            )

    def check_caches(self) -> None:
        unpersist_scopes: set[int] = set()
        unnamed_unpersist_scopes: set[int] = set()
        for n in self.nodes:
            if isinstance(n, ast.Call) and self.method_of(n) == "unpersist":
                scope = id(self.scope_of(n))
                unpersist_scopes.add(scope)
                if not isinstance(n.func.value, ast.Name):  # type: ignore[union-attr]
                    unnamed_unpersist_scopes.add(scope)
        for c in self.cache_calls:
            name = self.cached_name_of.get(id(c)) or self.assigned_name(c)
            scope = id(self.scope_of(c))
            if name is not None:
                if name in self.unpersisted_names:
                    continue
                if scope in unnamed_unpersist_scopes:
                    continue
            elif scope in unpersist_scopes:
                continue
            label = name + ".unpersist()" if name else ".unpersist()"
            self.add(
                "cache-without-unpersist",
                c,
                "." + str(self.method_of(c)) + "() has no matching " + label + " in the same "
                "function or module.",
            )


def analyze_tree(path: str, source: str, tree: ast.Module) -> FileResult:
    return Analyzer(path, source, tree).run()
