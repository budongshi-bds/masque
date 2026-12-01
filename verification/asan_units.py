"""Report first-party compilation units with Cargo-recorded instrumentation."""
import json
import re
import subprocess
import sys
from pathlib import Path

PACKAGES = {"masque-server", "masque-wire", "masque-e2e", "masque-probe"}


def collect(target, messages):
    units = set()
    instrumented_libraries = set()
    for line in messages:
        msg = json.loads(line)
        if msg.get("reason") != "compiler-artifact":
            continue
        package = Path(msg["manifest_path"]).parent.name
        # The root package's checkout directory has no prescribed name.
        if msg["package_id"].split("#")[-1].split("@")[0] in PACKAGES:
            package = msg["package_id"].split("#")[-1].split("@")[0]
        if Path(msg["manifest_path"]).resolve() == Path("Cargo.toml").resolve():
            package = "masque-server"
        if package not in PACKAGES or "custom-build" in msg["target"]["kind"]:
            continue
        for filename in msg["filenames"]:
            path = Path(filename).resolve()
            if not path.is_relative_to(target):
                continue
            if path.suffix != ".rlib" and filename != msg.get("executable"):
                continue
            digest = path.stem.rsplit("-", 1)[-1]
            if path.parent.name == "deps":
                directory = path.parent.parent / ".fingerprint" / f"{package}-{digest}"
            elif path.parent.name == "out" and path.parent.parent.name == digest:
                directory = path.parent.parent / "fingerprint"
            else:
                raise ValueError(f"unknown Cargo artifact layout for {path.name}")
            fingerprints = list(directory.glob("*.json"))
            if len(fingerprints) != 1:
                raise ValueError(f"missing unique rustc fingerprint for {path.name}")
            flags = json.loads(fingerprints[0].read_text())["rustflags"]
            if "-Zsanitizer=address" not in flags:
                raise ValueError(f"missing address sanitizer in actual flags for {path.name}")
            if path.suffix == ".rlib":
                symbols = subprocess.check_output(["nm", "-u", path], text=True, stderr=subprocess.DEVNULL)
                if not re.search(r"\b__asan_(report_|load|store|mem)", symbols):
                    raise ValueError(f"no ASan instrumentation references in {path.name}")
                instrumented_libraries.add(package)
            units.add((package, msg["target"]["name"], ",".join(msg["target"]["kind"]), digest))
    if {u[0] for u in units} != PACKAGES or not {"masque-server", "masque-wire"} <= instrumented_libraries:
        raise ValueError("incomplete first-party ASan artifacts")
    return sorted(units)


if __name__ == "__main__":
    for unit in collect(Path(sys.argv[1]).resolve(), sys.stdin):
        print(*unit)
