"""Independently replay a full Linux paired performance acceptance report."""
import argparse
from collections import Counter
import hashlib
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path

spec = spec_from_file_location("performance_baseline", Path(__file__).resolve().parents[1] / "scripts/performance-baseline.py")
bench = module_from_spec(spec)
spec.loader.exec_module(bench)


def check(report):
    required = {"complete", "platform", "config", "cases", "runs", "aggregates", "comparisons",
                "server_sha256", "client_sha256"}
    missing = required.difference(report)
    if missing:
        raise ValueError("missing report fields: " + ", ".join(sorted(missing)))
    cfg = report["config"]
    if not report["complete"] or report["platform"]["os"] != "linux" or cfg["comparison"] != "paired":
        raise ValueError("a completed paired Linux report is required")
    rounds = cfg["rounds"]
    if rounds < 16 or rounds % 2 or cfg["rtt_samples"] < 1024 or cfg["tcp_bytes"] < 512 * 1024**2:
        raise ValueError("insufficient sampling for full performance acceptance")
    if not (0 < cfg["regression_pct"] <= 10 and 0 <= cfg["shortfall_tolerance_pp"] <= 1):
        raise ValueError("paired regression or shortfall tolerance exceeds the acceptance limit")
    if not (cfg["duration"] >= 3 and cfg["setup_cohorts"] >= 9):
        raise ValueError("paired runs require at least 3 seconds and 9 setup cohorts")
    expected = bench.cases("gso", host_platform="linux")
    expected.append({"name": "udp-h3-migrated", "mode": "udp", "transport": "http3", "shards": 1, "migrated": True})
    if report["cases"] != expected:
        raise ValueError("missing or altered GSO or migration workload")
    planned = bench.schedule(expected, ["reference", "candidate"], rounds)
    if len(report["runs"]) != rounds * len(expected) * 2:
        raise ValueError("incomplete or extra paired runs")
    for (number, case, label), run in zip(planned, report["runs"]):
        if (number, case["name"], label) != (run["round"], run["case"], run["label"]):
            raise ValueError("A/B order or workload differs from the paired design")
        bench.validate_records(run["records"], case)
    aggregates = bench.aggregate(report["runs"])
    compared = bench.compare_paired(report["runs"], aggregates, cfg["regression_pct"], cfg["shortfall_tolerance_pp"])
    # The statistics functions return confidence bounds as tuples. A saved
    # JSON report represents those same bounds as arrays.
    if aggregates != report["aggregates"] or json.loads(json.dumps(compared, allow_nan=False)) != report["comparisons"]:
        raise ValueError("reported statistics differ from independent replay")
    if not compared or any(row["paired_rounds"] != rounds for row in compared):
        raise ValueError("one or more metrics lack paired observations")
    counts = Counter(row["status"] for row in compared)
    return {"runs": len(report["runs"]), "rounds": rounds, "counts": counts,
            "performance_acceptance": "withheld" if counts["regression"] or counts["inconclusive"] else "clear"}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--require-clear", action="store_true")
    args = parser.parse_args()
    data = args.report.read_bytes()
    try:
        summary = check(json.loads(data))
    except (KeyError, TypeError, ValueError) as error:
        raise SystemExit(f"Invalid paired report: {error}") from error
    summary["report_sha256"] = hashlib.sha256(data).hexdigest()
    print(json.dumps(summary, indent=2))
    if args.require_clear and summary["performance_acceptance"] != "clear":
        raise SystemExit(1)
