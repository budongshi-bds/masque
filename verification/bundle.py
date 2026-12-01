"""Bundle immutable verification inputs and replay results for a clean Git SHA."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import platform
import subprocess
import tarfile

ROOT = Path(__file__).resolve().parents[1]

def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode().strip()

def add(archive, name, data):
    item = tarfile.TarInfo(name)
    item.size = len(data)
    item.mode = 0o644
    archive.addfile(item, io.BytesIO(data))

def bundle(dest, report_file, results):
    if git("status", "--porcelain"):
        raise ValueError("release evidence requires a clean working tree")
    sha = git("rev-parse", "HEAD")
    report = json.loads(report_file.read_text())
    if report["source"] != sha or set(report["passed"]) != {"z3", "lean", "kani", "tamarin"}:
        raise ValueError("missing replay results for release revision")
    required = {"mutations", "wire-miri", "linux-asan", "native-ubsan"} | {
        f"abi-{runner}-{libc}" for runner in ("ubuntu-24.04", "ubuntu-24.04-arm")
        for libc in ("gnu", "musl")}
    gates = {}
    for check in sorted(required):
        data = (results / f"{check}.json").read_bytes()
        gate = json.loads(data)
        if gate["source"] != sha or gate["check"] != check or gate["status"] != "passed":
            raise ValueError(f"invalid {check} result for release revision")
        expected_arch = "aarch64" if check.startswith("abi-ubuntu-24.04-arm-") else "x86_64"
        if gate.get("os") != "Linux" or gate.get("arch") != expected_arch:
            raise ValueError(f"unexpected runner for {check}")
        if check in {"linux-asan", "native-ubsan"} and not gate.get("units"):
            raise ValueError(f"missing instrumented units for {check}")
        if check in {"wire-miri", "mutations"} or check.startswith("abi-"):
            if not gate.get("details"):
                raise ValueError(f"missing recorded check details for {check}")
        gates[f"checks/{check}.json"] = data
    dest.mkdir(exist_ok=True, parents=True)
    path = dest / f"masque-verification-{sha}.tar.gz"
    inputs = git("ls-files", "verification").splitlines()
    digests = {}
    with tarfile.open(path, "w:gz") as archive:
        for name in inputs:
            data = (ROOT / name).read_bytes()
            add(archive, name, data)
            digests[name] = hashlib.sha256(data).hexdigest()
        for name, data in gates.items():
            add(archive, name, data)
            digests[name] = hashlib.sha256(data).hexdigest()
        replay = report_file.read_bytes()
        add(archive, "replay.json", replay)
        digests["replay.json"] = hashlib.sha256(replay).hexdigest()
        manifest = {"source": sha, "system": platform.system(), "architecture": platform.machine(),
                    "sha256": digests, "command": "python3 verification/replay.py all",
                    "requires": "Matching source checkout, pinned binaries and cached Cargo dependencies."}
        add(archive, "manifest.json", json.dumps(manifest, indent=2).encode())
    path.with_suffix(path.suffix + ".sha256").write_text(
        f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("results", type=Path)
    args = parser.parse_args()
    bundle(args.destination, args.report, args.results)
