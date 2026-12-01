"""Write a revision-bound CI result after the corresponding check succeeds."""
import argparse
import json
import platform
import subprocess
from pathlib import Path

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("name")
parser.add_argument("directory", type=Path)
parser.add_argument("--units", type=Path)
parser.add_argument("--details", type=Path)
args = parser.parse_args()
record = {"check": args.name, "source": subprocess.check_output(
    ["git", "rev-parse", "HEAD"], text=True).strip(),
    "os": platform.system(), "arch": platform.machine(), "status": "passed"}
if args.units:
    record["units"] = args.units.read_text().splitlines()
    if not record["units"]:
        raise ValueError("missing instrumentation manifest")
if args.details:
    record["details"] = args.details.read_text().splitlines()
    if not record["details"]:
        raise ValueError("missing check details")
args.directory.mkdir(parents=True, exist_ok=True)
(args.directory / f"{args.name}.json").write_text(json.dumps(record, indent=2) + "\n")
