"""Check that evidence references resolve and every unsafe site has a scope."""
import csv
import json
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def check():
    matrix = json.loads((ROOT / "verification/obligations.json").read_text())
    coverage = json.loads((ROOT / "verification/site-coverage.json").read_text())
    with (ROOT / "verification/unsafe.tsv").open() as stream:
        sites = list(csv.DictReader(stream, delimiter="\t"))
    if {site["file"] for site in sites} != set(coverage):
        raise ValueError("unsafe site coverage differs from the source inventory")
    for source, (evidence, scope) in coverage.items():
        if not (ROOT / source).is_file() or not (ROOT / evidence).is_file() or not scope:
            raise ValueError(f"missing unsafe evidence for {source}")
    paths = subprocess.check_output(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=ROOT
    ).decode().split("\0")
    identifiers = set()
    for path in paths:
        if path.endswith((".rs", ".py")) and not path.startswith("verification/check_matrix"):
            source = (ROOT / path).read_text()
            identifiers.update(re.findall(r"\b(?:fn|def)\s+(\w+)", source))
            identifiers.update(re.findall(r"interval_proof!\((\w+),", source))
    for component in matrix["concurrency"]:
        if not (ROOT / component["source"]).is_file() or set(component["tests"]) - identifiers:
            raise ValueError(f'stale concurrency entry {component["component"]}')
    seen = set()
    for row in matrix["obligations"]:
        if row["id"] in seen or not (ROOT / row["implementation"]).is_file():
            raise ValueError(f'invalid obligation {row["id"]}')
        seen.add(row["id"])
        for ref in row["tests"] + row["evidence"]:
            if ref not in identifiers and not (ROOT / ref).is_file():
                raise ValueError(f'{row["id"]} has a stale evidence reference {ref}')
    print(f"{len(seen)} obligations, {len(sites)} unsafe sites across {len(coverage)} files")


if __name__ == "__main__":
    check()
