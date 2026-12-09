"""Conservative v15.2 plaintext-closure extraction.

Based on the static-stage idea in caomod2077's MIT-licensed readable fork.
Keep the actual entry call, closure parameters, preambles and helper bindings.
Only discard function-valued table members proven unreachable from that entry.
Unknown dispatch, escaping self references and table mutation reject the stage.
"""
import json
import math
import sys

from pes_process_limits import apply
apply()

import pes_backend as backend
import pes_luauast as luauast

MAX_ITEMS = 4096
MAX_STATES = 8192
HEADER = "-- STATIC EXTRACTION: dependency-preserving candidate; equivalence unverified\n"


def nodes(value):
    todo = [value]
    while todo:
        item = todo.pop()
        if isinstance(item, dict):
            yield item
            todo.extend(v for k, v in item.items() if k != "local")
        elif isinstance(item, list):
            todo.extend(item)


def key_of(item):
    key = item.get("key") or {}
    if item.get("kind") == "record" or key.get("type") == "AstExprConstantString":
        return key.get("value")
    if item.get("kind") == "general" and key.get("type") == "AstExprConstantNumber":
        value = key["value"]
        if math.isfinite(value) and value == int(value):
            return int(value)
    raise ValueError("nonliteral table key")


def unwrap_proto(fn):
    if fn.get("type") != "AstExprFunction" or len(fn.get("args", [])) != 3:
        return None
    b1 = fn["body"]["body"]
    if len(b1) != 1 or b1[0]["type"] != "AstStatReturn" or len(b1[0]["list"]) != 1:
        return None
    f2 = b1[0]["list"][0]
    if f2["type"] != "AstExprFunction":
        return None
    b2 = f2["body"]["body"]
    if not b2 or b2[-1]["type"] != "AstStatReturn" or len(b2[-1]["list"]) != 1:
        return None
    f3 = b2[-1]["list"][0]
    if f3["type"] != "AstExprFunction" or f3.get("args") or f3.get("vararg"):
        return None
    return fn, f2, f3


def normalized(value):
    if isinstance(value, dict):
        return {k: normalized(v) for k, v in value.items() if "location" not in k.lower()}
    if isinstance(value, list):
        return [normalized(v) for v in value]
    return value


def extract(source):
    root = luauast.parse(source)
    body = root.get("body") or []
    if len(body) != 1 or body[0]["type"] != "AstStatReturn" or len(body[0]["list"]) != 1:
        raise ValueError("not a single wrapper return")
    call = body[0]["list"][0]
    member = call.get("func", {})
    inner = member.get("expr", {})
    args = inner.get("args", [])
    if (call.get("type") != "AstExprCall" or not call.get("self") or
            member.get("type") != "AstExprIndexName" or member.get("op") != ":" or
            inner.get("type") != "AstExprCall" or inner.get("func", {}).get("global") != "setmetatable" or
            len(args) != 2 or args[0].get("type") != "AstExprTable" or
            args[1].get("type") != "AstExprTable" or args[1].get("items")):
        raise ValueError("not a supported helper-table wrapper")
    table = args[0]
    items = table["items"]
    if len(items) > MAX_ITEMS:
        raise ValueError("helper-table size limit")
    by_key = {}
    for item in items:
        key = key_of(item)
        if key in by_key:
            raise ValueError("duplicate helper-table key")
        by_key[key] = item["value"]
    entry = member["index"]
    entry_fn = by_key.get(entry, {})
    if entry_fn.get("type") != "AstExprFunction" or not entry_fn.get("args"):
        raise ValueError("entry method is not a literal function")
    entry_body = entry_fn["body"]["body"]
    if len(entry_body) != 1 or entry_body[0]["type"] != "AstStatReturn" or len(entry_body[0]["list"]) != 1:
        raise ValueError("entry method has an unknown bootstrap")
    invoke = entry_body[0]["list"][0]
    layers = []
    while invoke.get("type") == "AstExprCall":
        layers.append(invoke)
        invoke = invoke["func"]
    self_location = entry_fn["args"][0]["location"]

    def is_self(node, locations):
        return (isinstance(node, dict) and node.get("type") == "AstExprLocal" and
                node["local"]["location"] in locations)

    def self_key(node, locations):
        if node.get("type") not in ("AstExprIndexName", "AstExprIndexExpr") or not is_self(node["expr"], locations):
            return None
        if node["type"] == "AstExprIndexName":
            return node["index"]
        return key_of({"kind": "general", "key": node["index"]})

    selected = self_key(invoke, {self_location})
    if len(layers) != 3 or selected is None or not unwrap_proto(by_key.get(selected, {})):
        raise ValueError("entry does not call a known plaintext prototype")

    pending = [(entry, (0,))]
    visited = set()
    reachable = set()
    while pending:
        key, positions = pending.pop()
        state = (key, positions)
        if state in visited:
            continue
        visited.add(state)
        if len(visited) > MAX_STATES:
            raise ValueError("dependency-state limit")
        fn = by_key[key]
        if any(i >= len(fn["args"]) for i in positions):
            raise ValueError("self passed through varargs")
        locations = {fn["args"][i]["location"] for i in positions}
        reachable.add(key)
        allowed = set()
        for node in nodes(fn["body"]):
            typ = node.get("type")
            if typ == "AstExprGlobal" and node.get("global") in ("debug", "getfenv", "setfenv", "load", "loadstring", "require"):
                raise ValueError("environment introspection requires the original wrapper")
            if typ in ("AstStatAssign", "AstStatCompoundAssign", "AstStatFunction"):
                targets = node.get("vars") or [node.get("var") or node.get("name")]
                if any(is_self(n, locations) for target in targets for n in nodes(target)):
                    raise ValueError("helper-table mutation")
            if typ in ("AstExprIndexName", "AstExprIndexExpr") and is_self(node["expr"], locations):
                dep = self_key(node, locations)
                if dep not in by_key:
                    raise ValueError("missing helper dependency")
                allowed.add(id(node["expr"]))
                if by_key[dep].get("type") == "AstExprFunction":
                    # Function-valued members are only safe through direct calls.
                    allowed.add(("callee", id(node)))
            if typ == "AstExprCall":
                target = node["func"]
                dep = self_key(target, locations)
                passed = tuple(i for i, arg in enumerate(node["args"]) if is_self(arg, locations))
                if dep is not None and by_key.get(dep, {}).get("type") == "AstExprFunction":
                    positions2 = (0,) if node.get("self") else passed
                    if node.get("self") and passed:
                        raise ValueError("self duplicated in a method call")
                    pending.append((dep, positions2))
                    allowed.add(("called", id(target)))
                    allowed.update(id(node["args"][i]) for i in passed)
                elif passed:
                    raise ValueError("helper table escapes to another function")
        for node in nodes(fn["body"]):
            if is_self(node, locations) and id(node) not in allowed:
                raise ValueError("helper table escapes or is aliased")
            if ("callee", id(node)) in allowed and ("called", id(node)) not in allowed:
                raise ValueError("indirect helper-function reference")

    removed = [key_of(it) for it in items
               if it["value"].get("type") == "AstExprFunction" and key_of(it) not in reachable]
    if not removed:
        raise ValueError("no unreachable function members to extract")
    table["items"] = [it for it in items if key_of(it) not in removed]
    from obfuscators.luraph_v15 import pes_vmmap as vmmap
    if vmmap.find_dispatchers(root):
        raise ValueError("reachable code still contains a VM dispatcher")
    text = luauast.render(root) + "\n"
    # A valid parse alone does not prove that a printer retained the input AST.
    if normalized(root) != normalized(luauast.parse(text)):
        raise ValueError("static extraction failed AST round-trip verification")
    return HEADER + text, {"entry": entry, "main_key": selected,
                           "retained_functions": len(reachable), "removed_functions": len(removed)}


def main():
    if len(sys.argv) != 4:
        return 1
    with open(sys.argv[1], encoding="latin-1") as handle:
        source = handle.read()
    try:
        text, info = backend.run_big_stack(extract, source)
    except (ValueError, SyntaxError, RuntimeError, KeyError, RecursionError):
        # Payload source and parser exception snippets can contain private data.
        sys.stderr.write("static-extract: unsupported wrapper; retaining VM pipeline\n")
        return 2
    with open(sys.argv[2], "x", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    with open(sys.argv[3], "x", encoding="utf-8") as handle:
        json.dump(info, handle)
    return 0


if __name__ == "__main__":
    sys.exit(main())
