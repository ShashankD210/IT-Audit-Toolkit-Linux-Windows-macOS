#!/usr/bin/env python3
"""Combine per-endpoint audit JSON reports into a fleet-level JSON summary."""
import argparse
import datetime
import json
import pathlib
import stat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Destination JSON path")
    parser.add_argument("reports", nargs="+", help="Endpoint report JSON files")
    args = parser.parse_args()

    endpoints = []
    findings = []
    severity_counts = {name: 0 for name in ("Critical", "High", "Medium", "Low")}
    for name in args.reports:
        path = pathlib.Path(name)
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
        endpoint = {
            "host": payload.get("host", "unknown"),
            "platform": payload.get("platform", "unknown"),
            "generated": payload.get("generated"),
            "score": payload.get("analysis", {}).get("score"),
            "report": str(path),
        }
        endpoints.append(endpoint)
        for finding in payload.get("analysis", {}).get("findings", []):
            item = dict(finding)
            item["host"] = endpoint["host"]
            item["platform"] = endpoint["platform"]
            findings.append(item)
            if item.get("severity") in severity_counts:
                severity_counts[item["severity"]] += 1

    scores = [item["score"] for item in endpoints if isinstance(item["score"], (int, float))]
    result = {
        "schema_version": "1.0",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "endpoint_count": len(endpoints),
        "scored_endpoint_count": len(scores),
        "average_score": round(sum(scores) / len(scores), 1) if scores else None,
        "severity_counts": severity_counts,
        "endpoints": endpoints,
        "findings": findings,
    }
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    if hasattr(output, "chmod"):
        output.chmod(stat.S_IRUSR | stat.S_IWUSR)


if __name__ == "__main__":
    main()
