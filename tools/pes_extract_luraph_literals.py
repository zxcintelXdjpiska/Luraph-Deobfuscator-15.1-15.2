"""Extract literal function-valued entries from a Luraph wrapper table.

This is a source-preserving catalogue, not a claim that the functions are
reachable, independently executable, or equivalent to the protected script.
It does not execute the input or evaluate the VM.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CORE = os.path.join(HERE, "..", "core")
if CORE not in sys.path:
    sys.path.insert(0, CORE)

import pes_backend as backend
import pes_luauast as luauast


HEADER = """-- STATIC LITERAL-FUNCTION CATALOG
-- Extracted from a Luraph wrapper table; this is NOT a complete or executable deobfuscation.
-- Reachability, VM dispatch, and captured outer bindings have not been resolved.
local __LURAPH_LITERAL_FUNCTIONS = {
"""


def wrapper_table(root):
    body = root.get("body") or []
    for statement in body:
        if statement.get("type") != "AstStatReturn" or len(statement.get("list") or []) != 1:
            continue
        node = statement["list"][0]
        while isinstance(node, dict):
            if node.get("type") == "AstExprCall":
                function = node.get("func") or {}
                if function.get("type") == "AstExprGlobal" and function.get("global") == "setmetatable":
                    args = node.get("args") or []
                    if args and args[0].get("type") == "AstExprTable":
                        return args[0]
                    return None
                node = function
            elif node.get("type") in ("AstExprIndexName", "AstExprIndexExpr"):
                node = node.get("expr")
            elif node.get("type") == "AstExprGroup":
                node = node.get("expr")
            else:
                break
    return None


def lua_key(item, implicit_index):
    kind = item.get("kind")
    if kind == "item":
        implicit_index += 1
        return str(implicit_index), implicit_index
    key = item.get("key") or {}
    if kind == "record" or key.get("type") == "AstExprConstantString":
        return "[" + luauast.quote(key.get("value", "")) + "]", implicit_index
    if key.get("type") == "AstExprConstantNumber":
        return "[" + luauast.num(key.get("value")) + "]", implicit_index
    if key.get("type") == "AstExprConstantBool":
        return "[" + ("true" if key.get("value") else "false") + "]", implicit_index
    return None, implicit_index


def function_hints(function):
    todo = [function]
    nodes_seen = 0
    nested_functions = 0
    globals_seen = []
    strings_seen = []
    methods_seen = []
    globals_set = set()
    strings_set = set()
    methods_set = set()
    while todo:
        node = todo.pop()
        if isinstance(node, dict):
            nodes_seen += 1
            kind = node.get("type")
            if kind == "AstExprFunction" and node is not function:
                nested_functions += 1
            elif kind == "AstExprGlobal":
                name = node.get("global")
                if name and name not in globals_set:
                    globals_set.add(name)
                    globals_seen.append(name)
            elif kind == "AstExprConstantString":
                value = node.get("value", "")
                if value and len(value) <= 160 and value not in strings_set and len(strings_seen) < 80:
                    strings_set.add(value)
                    strings_seen.append(value)
            elif kind == "AstExprIndexName":
                name = node.get("index")
                if name and name not in methods_set:
                    methods_set.add(name)
                    methods_seen.append(name)
            todo.extend(v for key, v in node.items() if key != "local")
        elif isinstance(node, list):
            todo.extend(node)
    return {"node_count": nodes_seen, "nested_functions": nested_functions,
            "globals": globals_seen, "method_names": methods_seen,
            "string_literals": strings_seen}


def extract(source):
    root = luauast.parse(source)
    table = wrapper_table(root)
    if table is None:
        raise ValueError("no top-level setmetatable wrapper table found")

    out = [HEADER]
    entries = []
    implicit_index = 0
    for item in table.get("items") or []:
        value = item.get("value") or {}
        key, implicit_index = lua_key(item, implicit_index)
        if value.get("type") != "AstExprFunction" or key is None:
            continue
        rendered = luauast.render(value)
        if not rendered:
            continue
        location = value.get("location", "unknown")
        kind = item.get("kind", "unknown")
        out.append("  -- table key %s; source location %s; field kind %s\n" % (key, location, kind))
        out.append("  [%s] = %s,\n" % (key.strip("[]"), rendered.replace("\n", "\n  ")))
        entries.append({"key": key, "kind": kind, "location": location,
                        "parameters": [a.get("name", "") for a in value.get("args") or []],
                        "vararg": bool(value.get("vararg")),
                        **function_hints(value)})

    if not entries:
        raise ValueError("wrapper table contains no literal function entries")
    out.append("}\nreturn __LURAPH_LITERAL_FUNCTIONS\n")
    return "".join(out), entries


def main():
    if len(sys.argv) != 4:
        return 2
    input_path, output_path, report_path = sys.argv[1:]
    with open(input_path, "rb") as handle:
        raw = handle.read()
    source = raw.decode("latin-1")
    text, entries = backend.run_big_stack(extract, source)
    encoded = text.encode("latin-1")
    with open(output_path, "xb") as handle:
        handle.write(encoded)
    report = {
        "version": 1,
        "mode": "literal-function-catalog",
        "complete_deobfuscation": False,
        "executable": False,
        "reachable_functions_resolved": False,
        "input": os.path.abspath(input_path),
        "input_bytes": len(raw),
        "input_sha256": hashlib.sha256(raw).hexdigest(),
        "catalog": os.path.abspath(output_path),
        "catalog_bytes": len(encoded),
        "catalog_sha256": hashlib.sha256(encoded).hexdigest(),
        "function_entries": len(entries),
        "entries": entries,
    }
    with open(report_path, "x", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, indent=2)
        handle.write("\n")
    print("[*] extracted %d literal function entries (catalog only; not a complete deobfuscation)" % len(entries))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, SyntaxError, RuntimeError, RecursionError) as error:
        sys.stderr.write("literal-function extraction failed: %s\n" % error)
        sys.exit(1)
