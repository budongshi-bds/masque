#!/usr/bin/env python3
"""Run the verification checks using a preinstalled, version-pinned toolchain."""
import argparse
import json
import os
import platform
from pathlib import Path
import re
import subprocess
import sys

import protocol_models

ROOT = Path(__file__).resolve().parents[1]
MODELS = ROOT / "verification" / "models"


def run(*command, stream=False):
    with subprocess.Popen(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, env={**os.environ, "CARGO_NET_OFFLINE": "true"}) as process:
        lines = []
        for line in process.stdout:
            if stream:
                print(line, end="", flush=True)
            lines.append(line)
        output = "".join(lines)
        code = process.wait()
    if code:
        raise RuntimeError(f"{command[0]} exited {code}\n{output[-3000:]}")
    return output.strip()


def require(output, pattern):
    if not re.search(pattern, output, re.MULTILINE):
        raise RuntimeError(f"expected output matching {pattern!r}")


def z3():
    require(run("z3", "-version"), r"^Z3 version 5\.4\.1\b")
    properties = []
    for file, pairs in [("qsid.smt2", 1), ("limits.smt2", 6), ("timeouts.smt2", 3)]:
        if run("z3", str(MODELS / file)).splitlines() != ["sat", "unsat"] * pairs:
            raise RuntimeError(f"{file}: expected satisfiable domains and unsatisfiable negations")
        properties.append({"file": file, "sat_unsat_pairs": pairs})
    return properties


def lean():
    binary = os.environ.get("LEAN", "lean")
    require(run(binary, "--version"), r"version 4\.36\.0,.*commit 611c117bfaf7b7ae1cfcf246ce6fba31e8f509e9")
    theorems = {}
    for source in sorted(MODELS.glob("*.lean")):
        expected = re.findall(r"^theorem (\w+) ", source.read_text(), re.MULTILINE)
        if not expected:
            raise RuntimeError(f"{source.name}: no theorems")
        output = run(binary, "-DwarningAsError=true", str(source))
        audited = []
        for line in output.splitlines():
            match = re.fullmatch(r"'Masque\.(\w+)' (?:does not depend on any axioms|depends on axioms: \[([^\]]+)\])", line)
            if not match or (match[2] and not set(match[2].split(", ")) <= {"propext", "Classical.choice", "Quot.sound"}):
                raise RuntimeError(f"unexpected Lean axiom report: {line}")
            audited.append(match[1])
        theorems[source.name] = audited
        if sorted(expected) != sorted(audited):
            raise RuntimeError(f"{source.name}: missing or extra axiom audits")

    rust = run("cargo", "test", "--locked", "--manifest-path", "verification/rust/Cargo.toml",
               "--test", "lifecycle", "projected_edges", "--", "--nocapture").splitlines()
    nodes = {line[5:] for line in rust if line.startswith("node ")}
    actual = {line for line in rust if line.startswith("edge ")}
    model = run(binary, "--run", str(MODELS / "Lifecycle.lean")).splitlines()
    expected = {line for line in model if line.startswith("edge ")
                and " ".join(line.split()[1:6]) in nodes}
    if not actual or expected != actual:
        raise RuntimeError(f"Lean/BFS edges differ: {len(expected - actual)} missing, "
                           f"{len(actual - expected)} extra")
    print(f"  {len(nodes)} projections, {len(actual)} non-stuttering edges", flush=True)

    return {"audited_theorems": theorems, "projected_nodes": len(nodes), "projected_edges": len(actual)}


def kani():
    versions = run("cargo", "kani", "--version")
    require(versions, r"Kani Rust Verifier 0\.68\.0\b")
    require(versions, r"CBMC 6\.11\.0\b")
    bundle = Path(os.environ.get("KANI_HOME", Path.home() / ".kani")) / "kani-0.68.0"
    compiler = (bundle / "rustc-version").read_text().strip()
    require(compiler, r"rustc 1\.100\.0-nightly \(8925ea358 2026-08-20\)")
    print(f"Kani 0.68.0, CBMC 6.11.0, {compiler}, {platform.system()}/{platform.machine()}, timer map: two-key table, other harnesses: no Kani stubs", flush=True)
    groups = [
        (["-p", "masque-wire"],
         {"production_varint_roundtrip", "production_stream_association",
          "production_retry_envelope", "production_retry_fields", "production_retry_roundtrip",
          "production_capsule_split", "production_ip_header_projection",
          "production_ip_control_limits", "production_uri_hex_digit"}),
        (["--manifest-path", "verification/rust/Cargo.toml"],
         {"ipv4_intervals", "ipv6_intervals", "reservation_and_release",
          "batch_groups_cover_reported_prefix", "timer_replacement_and_cancel", "ipv6_pool_cursor", "production_percent_triplet"}),
    ]
    checked = []
    for args, names in groups:
        output = run("cargo", "kani", *args, "--output-format", "terse", stream=True)
        count = len(names)
        require(output, rf"{count} successfully verified harnesses, 0 failures, {count} total")
        harnesses = re.findall(r"^Checking harness ([^ ]+)\.\.\.$", output, re.MULTILINE)
        if {name.split("::")[-1] for name in harnesses} != names:
            raise RuntimeError("unexpected Kani harness set")
        checked.extend(harnesses)
    return {"compiler": compiler, "harnesses": checked, "timer_positions": "two-key table",
            "syscall_contract": "per-batch success prefix or error, arbitrary valid fallback prefix"}


def tamarin():
    require(run("tamarin-prover", "--version"), r"tamarin-prover 1\.12\.0\b")
    require(run("maude", "--version"), r"^3\.5\.1$")
    protocol_models.check(MODELS / "Authorization.spthy", run, require)
    return {lemma: {"witness": witness, "relaxation": "falsified"}
            for lemma, (witness, _) in protocol_models.CASES.items()}


if __name__ == "__main__":
    checks = {"z3": z3, "lean": lean, "kani": kani, "tamarin": tamarin}
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("check", choices=["all", *checks])
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    results = {}
    try:
        for name, check in checks.items():
            if args.check in ("all", name):
                results[name] = check()
                print(f"{name}: passed", flush=True)
        if args.report:
            if run("git", "status", "--porcelain"):
                raise RuntimeError("release replay reports require a clean source revision")
            args.report.write_text(json.dumps({
                "source": run("git", "rev-parse", "HEAD"), "passed": list(results), "results": results,
                "tool_versions": {"z3": "5.4.1", "lean": "4.36.0", "kani": "0.68.0",
                                  "cbmc": "6.11.0", "tamarin": "1.12.0", "maude": "3.5.1"},
                "system": platform.system(), "architecture": platform.machine()
            }, indent=2) + "\n")
    except (OSError, RuntimeError) as error:
        sys.exit(str(error))
