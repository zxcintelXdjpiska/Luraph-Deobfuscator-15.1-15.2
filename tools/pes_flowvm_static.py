"""Flow VM static frontend. Parses input; never evaluates the analyzed program."""
import hashlib
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "core"))

import pes_backend as backend
import pes_luauast as luauast


HEADER = """-- Flow VM: static cleanup; the virtual machine is still present.
-- This file is not a recovered original program. See the adjacent .pesflow/pes-report.json.
-- Static transforms do not execute input; local names are inferred.
"""
OBFUSCATED = re.compile(r"[Il1oO0_]{3,}\Z")


def walk(node):
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def unwrap(node):
    while node and node.get("type") == "AstExprGroup":
        node = node["expr"]
    return node


def wrapper_function(root):
    body = root.get("body", [])
    if len(body) != 1 or body[0].get("type") != "AstStatReturn":
        return None
    values = body[0].get("list", [])
    if len(values) != 1 or values[0].get("type") != "AstExprCall":
        return None
    function = unwrap(values[0].get("func"))
    return function if function and function.get("type") == "AstExprFunction" else None


def source_size(node, line_offsets):
    begin, end = (tuple(map(int, item.split(","))) for item in node["location"].split(" - "))
    return line_offsets[end[0]] + end[1] - line_offsets[begin[0]] - begin[1]


def assigned_functions(root, line_offsets):
    result = []
    for node in walk(root):
        if node.get("type") in ("AstStatLocalFunction", "AstStatFunction"):
            function = node["func"]
            result.append((node["name"], function, source_size(function, line_offsets)))
            continue
        if node.get("type") not in ("AstStatAssign", "AstStatLocal"):
            continue
        for target, value in zip(node.get("vars", []), node.get("values", [])):
            if value.get("type") == "AstExprFunction":
                result.append((target, value, source_size(value, line_offsets)))

    return result


def local_binding(target):
    if target.get("type") == "AstExprLocal":
        return target["local"]
    if target.get("type") == "AstLocal":
        return target
    return None


def rename_locals(root, functions):
    bindings = {}
    reserved = set()
    for node in walk(root):
        if node.get("type") == "AstLocal":
            bindings.setdefault(node["location"], {"original": node["name"], "location": node["location"]})
            reserved.add(node["name"])
        elif node.get("type") == "AstExprGlobal":
            reserved.add(node["global"])
    names = {}

    def assign(binding, proposed):
        if not binding or binding["location"] in names:
            return
        candidate = proposed
        suffix = 2
        while candidate in reserved:
            candidate = proposed + "_" + str(suffix)
            suffix += 1
        reserved.add(candidate)
        names[binding["location"]] = candidate

    wrapper = wrapper_function(root)
    if wrapper:
        statements = wrapper["body"].get("body", [])
        last = statements[-1] if statements else {}
        values = last.get("list", [])
        call = values[0] if len(values) == 1 else {}
        function = call.get("func", {}) if call.get("type") == "AstExprCall" else {}
        if function.get("type") in ("AstExprIndexExpr", "AstExprIndexName"):
            assign(local_binding(function["expr"]), "vm_state")

    interpreters = []
    for target, function, size in sorted(functions, key=lambda item: -item[2]):
        binding = local_binding(target)
        # Structural heuristic: large vararg closures with register/proto access.
        if size < 20000 or not function.get("vararg") or not binding:
            continue
        index = len(interpreters) + 1
        assign(binding, "vm_execute_" + str(index))
        for argument, role in zip(function.get("args", []), ("proto", "upvalues", "seed")):
            assign(argument, role + "_" + str(index))
        interpreters.append({"binding": binding["location"], "location": function["location"], "source_bytes": size})

    for index, binding in enumerate(bindings.values(), 1):
        if OBFUSCATED.fullmatch(binding["original"]):
            assign(binding, "local_" + str(index).zfill(4))
    for node in walk(root):
        if node.get("type") == "AstLocal" and node["location"] in names:
            node["name"] = names[node["location"]]
    mapping = [{**binding, "renamed": names[location]} for location, binding in bindings.items() if location in names]
    return mapping, interpreters


def char_string(node):
    """Resolve bytes for inspection only, assuming the standard string.char."""
    node = unwrap(node)
    if not isinstance(node, dict):
        return None
    if node.get("type") == "AstExprConstantString":
        return node["value"]
    if node.get("type") == "AstExprBinary" and node.get("op") == "Concat":
        left, right = char_string(node["left"]), char_string(node["right"])
        return left + right if left is not None and right is not None else None
    if node.get("type") != "AstExprCall":
        return None
    function = node.get("func", {})
    base = function.get("expr", {})
    if (function.get("type") == "AstExprIndexName" and function.get("index") == "char"
            and function.get("op") == "." and base.get("type") == "AstExprGlobal"
            and base.get("global") == "string"):
        arguments = [unwrap(item) for item in node.get("args", [])]
        if all(item.get("type") == "AstExprConstantNumber" and 0 <= item["value"] <= 255
               and float(item["value"]).is_integer() for item in arguments):
            return "".join(chr(int(item["value"])) for item in arguments)
    return None


def inspect_char_strings(root):
    results = []

    def visit(node):
        if isinstance(node, list):
            for value in node:
                visit(value)
        elif isinstance(node, dict):
            resolved = char_string(node)
            if resolved is not None and any(item.get("type") == "AstExprCall" for item in walk(node)):
                results.append({"location": node["location"], "value": resolved,
                                "assumption": "standard string.char; output expression was not replaced"})
                return
            for key, value in node.items():
                if key != "local":
                    visit(value)

    visit(root)
    return results


def fold_strings(root):
    counts = {"concatenations": 0}

    def replace(node):
        if isinstance(node, list):
            return [replace(value) for value in node]
        if not isinstance(node, dict):
            return node
        for key, value in list(node.items()):
            if key != "local":
                node[key] = replace(value)
        current = unwrap(node)
        value = None
        if current.get("type") == "AstExprBinary" and current.get("op") == "Concat":
            left, right = unwrap(current["left"]), unwrap(current["right"])
            if left.get("type") == right.get("type") == "AstExprConstantString":
                value = left["value"] + right["value"]
                counts["concatenations"] += 1
        if value is not None:
            return {"type": "AstExprConstantString", "value": value, "location": node["location"]}
        return node

    replace(root)
    return counts


def analyze(source, raw):
    root = luauast.parse(source)
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    functions = assigned_functions(root, offsets)
    function_metadata = [{"target": luauast.render(target) if target["type"] != "AstLocal" else target["name"],
                          "location": function["location"], "source_bytes": size,
                          "parameters": len(function.get("args", [])), "vararg": bool(function.get("vararg"))}
                         for target, function, size in functions]
    node_counts = {}
    for node in walk(root):
        kind = node.get("type")
        if kind:
            node_counts[kind] = node_counts.get(kind, 0) + 1
    mapping, interpreters = rename_locals(root, functions)
    inspected_strings = inspect_char_strings(root)
    transformations = fold_strings(root)
    version = re.search(r"(?im)^\s*--\s*Flow\s*VM\s+v?(\d+(?:\.\d+)*)", source[:1024])
    report = {
        "format_version": 1, "obfuscator": "flow_vm", "version": version.group(1) if version else None,
        "result_kind": "static-vm-cleanup", "full_devirtualization": False,
        "vm_removed": False, "runtime_executed": False, "syntax_valid": True,
        "source_bytes": len(raw), "source_sha256": hashlib.sha256(raw).hexdigest(),
        "transformations": {"numbers_normalized": node_counts.get("AstExprConstantNumber", 0),
                            "locals_renamed": len(mapping), **transformations},
        "interpreters": interpreters, "assigned_functions": function_metadata,
        "node_counts": node_counts, "local_names": mapping,
        "inspected_char_strings": inspected_strings,
        "limitations": ["The encrypted VM payload and its dispatch remain in the output.",
                        "Static cleanup does not establish reachability or recover the original source.",
                        "Names for interpreter closures and arguments are structural inferences.",
                        "Changing local names/formatting may affect source/stack integrity checks."],
    }
    text = HEADER + luauast.render(root) + "\n"
    # Check the complete generated file before publishing any output.
    luauast.parse(text)
    strings = []
    seen = set()
    for node in walk(root):
        if node.get("type") == "AstExprConstantString" and node["value"] not in seen:
            seen.add(node["value"])
            strings.append({"location": node["location"], "value": node["value"]})
    catalog = None
    if "--extract-literals" in sys.argv:
        parts = ["-- Flow VM literal-function catalog; captured bindings and reachability are unresolved.",
                 "-- This catalog is not a standalone recovered program.", "return {"]
        for index, (target, function, _) in enumerate(functions, 1):
            parts.append("  -- function %d; original location %s" % (index, function["location"]))
            parts.append("  [%d] = %s," % (index, luauast.render(function)))
        parts.append("}")
        catalog = "\n".join(parts) + "\n"
        luauast.parse(catalog)
    return text, report, strings, catalog


def main():
    if len(sys.argv) < 4:
        raise ValueError("usage: pes_flowvm_static.py input output artifact-directory [--extract-literals]")
    input_path, output_path, artifact_directory = sys.argv[1:4]
    if os.path.exists(output_path) or os.path.exists(artifact_directory):
        raise FileExistsError("Flow VM output already exists; choose a new output path")
    with open(input_path, "rb") as handle:
        raw = handle.read()
    text, report, strings, catalog = backend.run_big_stack(analyze, raw.decode("latin-1"), raw)
    os.makedirs(artifact_directory)
    blob_directory = os.path.join(artifact_directory, "blobs")
    report["strings"] = []
    string_lines = ["# Flow VM static strings (Lua escapes); encrypted blobs are stored separately."]
    for item in report["inspected_char_strings"]:
        string_lines.append("# Assuming standard string.char; expression at " + item["location"])
        string_lines.append(luauast.quote(item["value"]))
    for item in strings:
        encoded = item["value"].encode("latin-1")
        entry = {"location": item["location"], "bytes": len(encoded), "sha256": hashlib.sha256(encoded).hexdigest()}
        if len(encoded) >= 512:
            os.makedirs(blob_directory, exist_ok=True)
            filename = str(len(report["strings"]) + 1).zfill(3) + "-" + entry["sha256"][:12] + ".bin"
            with open(os.path.join(blob_directory, filename), "xb") as handle:
                handle.write(encoded)
            entry["blob"] = "blobs/" + filename
            entry["decoded"] = False
        else:
            entry["value"] = item["value"]
            string_lines.append(luauast.quote(item["value"]))
        report["strings"].append(entry)
    with open(os.path.join(artifact_directory, "pes-strings.txt"), "x", encoding="utf-8", newline="\n") as handle:
        handle.write("\n".join(string_lines) + "\n")
    if catalog is not None:
        with open(os.path.join(artifact_directory, "pes-catalog.luau"), "xb") as handle:
            handle.write(catalog.encode("latin-1"))
    with open(os.path.join(artifact_directory, "pes-report.json"), "x", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, ensure_ascii=True, indent=2)
        handle.write("\n")
    with open(output_path, "xb") as handle:
        handle.write(text.encode("latin-1"))
    print(json.dumps({"result_kind": report["result_kind"], "source_bytes": len(raw),
                      "locals_renamed": report["transformations"]["locals_renamed"],
                      "interpreter_candidates": len(report["interpreters"]),
                      "encrypted_blobs": sum("blob" in item for item in report["strings"])}))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print("Flow VM static analysis failed: " + str(error), file=sys.stderr)
        sys.exit(1)
