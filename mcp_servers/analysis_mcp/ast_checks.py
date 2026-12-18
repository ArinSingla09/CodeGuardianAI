"""AST checks for defects the packaged analysers miss: None handling, off-by-one,
resource leaks, division by zero, duplicated and long functions. Parses, never runs."""
from __future__ import annotations

import ast
import hashlib
from collections import defaultdict
from collections.abc import Iterator

NULLABLE_METHODS = {"fetchone", "first", "one_or_none", "scalar_one_or_none"}
RE_FUNCS = {"match", "search", "fullmatch"}
OPENERS = {("", "open"), ("sqlite3", "connect"), ("socket", "socket"), ("os", "fdopen"),
           ("io", "open"), ("gzip", "open"), ("psycopg2", "connect"), ("tarfile", "open")}
LONG_FUNCTION = 50
Hit = tuple[str, str, int, int, float, str]  # family, rule, start, end, confidence, explanation


def _func(call: ast.AST) -> tuple[str, str]:
    if isinstance(call, ast.Call):
        if isinstance(call.func, ast.Name):
            return "", call.func.id
        if isinstance(call.func, ast.Attribute):
            base = call.func.value
            return (base.id if isinstance(base, ast.Name) else "?"), call.func.attr
    return "", ""


def _nullable(node: ast.AST) -> str:
    """Name of the call when it can return None, else ''."""
    base, name = _func(node)
    if name in NULLABLE_METHODS:
        return f"{name}()"
    if base == "re" and name in RE_FUNCS:
        return f"re.{name}()"
    if base in ("os", "environ") and name in ("getenv",) and len(node.args) == 1 and not node.keywords:
        return "os.getenv()"
    if name == "get" and isinstance(node.func, ast.Attribute) and len(node.args) == 1 \
            and not node.keywords and not (isinstance(node.args[0], ast.Constant)
                                           and str(node.args[0].value).startswith(("http", "/"))) \
            and base not in ("requests", "httpx", "session", "client", "http"):
        return ".get()"
    return ""


def _own_nodes(fn: ast.AST) -> Iterator[ast.AST]:
    """Walk a function without entering nested functions or classes."""
    stack = list(ast.iter_child_nodes(fn))
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            stack.extend(ast.iter_child_nodes(n))


def _used_as_object(node: ast.AST, name: str) -> bool:
    """name.attr or name[...] - the operations that fail on None."""
    return isinstance(node, (ast.Attribute, ast.Subscript)) and isinstance(node.value, ast.Name) \
        and node.value.id == name


def _mentions(node: ast.AST, name: str) -> bool:
    return any(isinstance(n, ast.Name) and n.id == name for n in ast.walk(node))


def none_dereference(fn) -> Iterator[Hit]:
    nodes = list(_own_nodes(fn))
    for n in nodes:  # chained: cursor.fetchone()[0]
        if isinstance(n, (ast.Attribute, ast.Subscript)) and (src := _nullable(n.value)):
            yield ("none-dereference", "chained-none", n.lineno, n.end_lineno, 0.85,
                   f"{src} returns None when there is no result, and it is used immediately.")
    for a in nodes:
        if not (isinstance(a, ast.Assign) and len(a.targets) == 1 and isinstance(a.targets[0], ast.Name)
                and (src := _nullable(a.value))):
            continue
        name = a.targets[0].id
        uses = sorted((u for u in nodes if _used_as_object(u, name) and u.lineno > a.lineno),
                      key=lambda u: u.lineno)
        if not uses:
            continue
        guards = [g for g in nodes if isinstance(g, (ast.If, ast.IfExp, ast.While, ast.Assert, ast.BoolOp))
                  and _mentions(g.values[0] if isinstance(g, ast.BoolOp) else g.test, name)
                  and a.lineno < g.lineno <= uses[0].lineno]
        reassigned = any(isinstance(x, ast.Assign) and x is not a and any(
            isinstance(t, ast.Name) and t.id == name for t in x.targets)
            and a.lineno < x.lineno <= uses[0].lineno for x in nodes)
        caught = any(isinstance(t, ast.Try) and t.lineno <= uses[0].lineno <= t.body[-1].end_lineno and any(
            h.type is None or any(isinstance(i, ast.Name) and i.id in (
                "TypeError", "AttributeError", "Exception") for i in ast.walk(h.type))
            for h in t.handlers) for t in nodes)
        if not guards and not reassigned and not caught:
            yield ("none-dereference", "unchecked-none", uses[0].lineno, uses[0].end_lineno, 0.8,
                   f"'{name}' comes from {src} on line {a.lineno}, which returns None when there is "
                   "no result. It is used here without a check.")


def _is_len(node: ast.AST) -> str:
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "len" \
            and len(node.args) == 1:
        return ast.dump(node.args[0])
    return ""


def off_by_one(fn) -> Iterator[Hit]:
    for n in _own_nodes(fn):
        if isinstance(n, ast.Subscript) and (seq := _is_len(n.slice)) and seq == ast.dump(n.value):
            yield ("off-by-one", "index-len", n.lineno, n.end_lineno, 0.9,
                   "The last valid index is len(x) - 1, so indexing with len(x) always fails.")
        if not (isinstance(n, ast.For) and isinstance(n.target, ast.Name)
                and _func(n.iter) == ("", "range") and n.iter.args):
            continue
        var, stop = n.target.id, n.iter.args[1 if len(n.iter.args) > 1 else 0]
        plus, seq = 0, _is_len(stop)
        if isinstance(stop, ast.BinOp) and isinstance(stop.right, ast.Constant) and _is_len(stop.left):
            seq = _is_len(stop.left)
            if isinstance(stop.right.value, int):
                plus = stop.right.value * (1 if isinstance(stop.op, ast.Add) else -1)
        if not seq:
            continue
        for s in ast.walk(n):
            if not (isinstance(s, ast.Subscript) and ast.dump(s.value) == seq):
                continue
            shift = None
            if isinstance(s.slice, ast.Name) and s.slice.id == var:
                shift = 0
            elif isinstance(s.slice, ast.BinOp) and isinstance(s.slice.op, ast.Add) \
                    and isinstance(s.slice.left, ast.Name) and s.slice.left.id == var \
                    and isinstance(s.slice.right, ast.Constant) and isinstance(s.slice.right.value, int):
                shift = s.slice.right.value
            if shift is not None and shift + plus > 0:
                yield ("off-by-one", "range-len", s.lineno, s.end_lineno, 0.85,
                       f"The loop on line {n.lineno} lets this index reach len(sequence), "
                       "one past the last element.")
                break


def resource_leak(fn) -> Iterator[Hit]:
    nodes = list(_own_nodes(fn))
    for n in nodes:
        if isinstance(n, ast.Attribute) and _func(n.value) in OPENERS and n.attr in ("read", "write", "readlines"):
            yield ("resource-leak", "inline-open", n.lineno, n.lineno, 0.8, "")
        if not (isinstance(n, ast.Assign) and _func(n.value) in OPENERS and isinstance(n.targets[0], ast.Name)):
            continue
        name = n.targets[0].id
        closed = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute) and c.func.attr == "close"
                     and _mentions(c.func.value, name) for c in nodes)
        managed = any(isinstance(w, (ast.With, ast.AsyncWith)) and any(
            _mentions(i.context_expr, name) for i in w.items) for w in nodes)
        escapes = any(isinstance(r, (ast.Return, ast.Yield)) and r.value and (
            isinstance(r.value, ast.Name) and r.value.id == name or isinstance(r.value, ast.Tuple)
            and _mentions(r.value, name)) for r in nodes) or any(
            isinstance(x, ast.Assign) and isinstance(x.value, ast.Name) and x.value.id == name
            and isinstance(x.targets[0], (ast.Attribute, ast.Subscript)) for x in nodes)
        if not (closed or managed or escapes):
            yield ("resource-leak", "never-closed", n.lineno, n.lineno, 0.8,
                   f"'{name}' is opened here and never closed on any path in this function.")


def division_by_zero(fn) -> Iterator[Hit]:
    nodes = list(_own_nodes(fn))
    for n in nodes:
        if isinstance(n, ast.BinOp) and isinstance(n.op, (ast.Div, ast.FloorDiv)) and _is_len(n.right):
            arg = n.right.args[0]
            names = {x.id for x in ast.walk(arg) if isinstance(x, ast.Name)}
            guarded = any(isinstance(g, (ast.If, ast.IfExp)) and g.lineno <= n.lineno
                          and any(_mentions(g.test, x) for x in names) for g in nodes)
            if names and not guarded:
                yield ("division-by-zero", "div-len", n.lineno, n.end_lineno, 0.75, "")


def _shape(fn) -> str:
    body = fn.body[1:] if ast.get_docstring(fn) else fn.body
    return "".join(ast.dump(b) for b in body)


def check_file(text: str) -> tuple[list[Hit], list[tuple[str, str, int]]]:
    """Returns hits and (hash, name, line) for every function long enough to compare."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return [], []  # ruff reports the syntax error
    hits, shapes = [], []
    for fn in (n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))):
        for check in (none_dereference, off_by_one, resource_leak, division_by_zero):
            hits.extend(check(fn))
        length = fn.end_lineno - fn.lineno + 1
        if length > LONG_FUNCTION:
            hits.append(("long-function", "long-function", fn.lineno, fn.lineno, 0.9,
                         f"{fn.name} is {length} lines long (limit {LONG_FUNCTION})."))
        if sum(isinstance(n, ast.stmt) for n in ast.walk(fn)) >= 5:
            shapes.append((hashlib.sha256(_shape(fn).encode()).hexdigest(), fn.name, fn.lineno))
    return hits, shapes


def duplicates(shapes: dict[str, list[tuple[str, str, int]]]) -> Iterator[tuple[str, Hit]]:
    seen = defaultdict(list)
    for path in sorted(shapes):
        for h, name, line in shapes[path]:
            seen[h].append((path, name, line))
    for group in seen.values():
        first = group[0]
        for path, name, line in group[1:]:
            yield path, ("duplicate-code", "duplicate-function", line, line, 0.9,
                         f"{name} has the same body as {first[1]} in {first[0]}:{first[2]}.")


def metrics(text: str) -> dict:
    out = {"lines": len(text.splitlines()), "functions": 0, "max_function_lines": 0, "branches": 0}
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return out
    for n in ast.walk(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
            out["functions"] += 1
            out["max_function_lines"] = max(out["max_function_lines"], n.end_lineno - n.lineno + 1)
        out["branches"] += isinstance(n, (ast.If, ast.For, ast.While, ast.ExceptHandler, ast.BoolOp, ast.IfExp))
    return out
