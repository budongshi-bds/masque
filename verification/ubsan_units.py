"""List the BoringSSL C/C++ translation units compiled with Clang UBSan."""
import argparse
import json
from pathlib import Path
import shlex

def units(target):
    selected = set()
    for db in target.glob("**/build/boring-sys-*/out/**/compile_commands.json"):
        for item in json.loads(db.read_text()):
            source = Path(item["file"])
            if source.suffix not in {".c", ".cc", ".cpp", ".cxx"}:
                continue
            args = item.get("arguments") or shlex.split(item["command"])
            object_path = Path(item["directory"]) / args[args.index("-o") + 1]
            if not object_path.is_file():
                continue
            if "-fsanitize=undefined" not in args or "-fno-sanitize=undefined" in args:
                raise ValueError(f"missing UBSan for {source.name}")
            root = db.parent.parent
            path = (Path(item["directory"]) / source).resolve().relative_to(root.resolve())
            selected.add(str(path))
    if not selected:
        raise ValueError("missing BoringSSL compile database or C/C++ units")
    return sorted(selected)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    print("\n".join(units(args.target)))
