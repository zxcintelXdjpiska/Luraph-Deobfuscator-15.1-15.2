"""Capture getters for the pinned Flow VM build, without reprinting its source."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "core"))
import pes_luauast as luauast

SAMPLE_SHA256 = "c4052c4032df79a0671272a4b68e4572474a5a8ed13ef4592987f04ce9548e80"
HOOK = "l_0IoI0=IIo1I(o010l,nil,{Ol010O0})"


def walk(node):
    if isinstance(node, dict):
        yield node
        for key, value in node.items():
            if key != "local":
                yield from walk(value)
    elif isinstance(node, list):
        for value in node:
            yield from walk(value)


def instrument(source, root):
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))

    def offset(location):
        row, column = map(int, location.split(","))
        return offsets[row] + column

    insertions, metadata = {}, {}
    for statement in walk(root):
        kind = statement.get("type")
        if kind in ("AstStatAssign", "AstStatLocal"):
            pairs = zip(statement["vars"], statement["values"])
        elif kind == "AstStatLocalFunction":
            pairs = [(statement["name"], statement["func"])]
        else:
            continue
        for target, function in pairs:
            if function.get("type") != "AstExprFunction":
                continue
            human = target["name"] if target["type"] == "AstLocal" else luauast.render(target)
            label = function["location"]
            declared = {n["location"] for n in walk(function) if n.get("type") == "AstLocal"}
            free = {n["local"]["location"]: n["local"] for n in walk(function)
                    if n.get("type") == "AstExprLocal" and n["local"]["location"] not in declared}
            values = ["[\"__function\"]=" + human]
            values.extend("[%s]=%s" % (luauast.quote(key), value["name"])
                          for key, value in free.items())
            extra = "__flow_register(%s,function()return{%s}end)" % (luauast.quote(label), ",".join(values))
            at = offset(statement["location"].split(" - ")[1])
            insertions.setdefault(at, []).append(extra)
            metadata[label] = {"location": label, "label": human, "free": free}

    # Several function values may belong to one assignment. Insert once at its
    # end: separate insertions at that offset can generate invalid `;;` tokens.
    for at, extras in sorted(insertions.items(), reverse=True):
        extra = ";".join(extras)
        if source[at - 1:at] != ";":
            extra = ";" + extra
        if source[at:at + 1] != ";":
            extra += ";"
        source = source[:at] + extra + source[at:]

    if source.count(HOOK) != 1 or source.count("return l_0IoI0,ool0") != 1:
        raise ValueError("Flow VM scope interception point is not unique")
    source = source.replace(HOOK, "__flow_root=o010l;__flow_up={Ol010O0};" + HOOK)
    source = source.replace("return l_0IoI0,ool0",
                            '__flow_capture(__flow_root,oIOl,__flow_scopes,__flow_up);'
                            'error("SCOPE_CAPTURE_STOP",0);return l_0IoI0,ool0')
    return source, metadata


def main():
    if len(sys.argv) != 5:
        raise ValueError("usage: pes_flowvm_scopes.py input instrumented-source metadata ast")
    raw = Path(sys.argv[1]).read_bytes()
    if hashlib.sha256(raw).hexdigest() != SAMPLE_SHA256:
        raise ValueError("unsupported input fingerprint")
    root = luauast.parse(raw.decode("latin1"))
    source, metadata = instrument(raw.decode("latin1"), root)
    luauast.parse(source)
    with Path(sys.argv[2]).open("xb") as stream:
        stream.write(source.encode("latin1"))
    for target, value in [(sys.argv[3], metadata), (sys.argv[4], root)]:
        with Path(target).open("x", encoding="utf8") as stream:
            json.dump(value, stream, ensure_ascii=True)
    print(json.dumps({"registered_function_sites": len(metadata)}))


if __name__ == "__main__":
    main()
