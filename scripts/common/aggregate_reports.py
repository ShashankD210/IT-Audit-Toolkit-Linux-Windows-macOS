#!/usr/bin/env python3
"""Combine per-endpoint audit JSON reports into a fleet-level JSON summary."""
import argparse
import datetime
import json
import os
import pathlib


SEVERITIES = ("Critical", "High", "Medium", "Low")


def load_report(path):
    try:
        payload = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as error:
        raise ValueError(f"cannot read report {path.name}: {error}") from error
    if not isinstance(payload, dict):
        raise ValueError(f"report {path.name} must contain a JSON object")
    analysis = payload.get("analysis", {})
    if not isinstance(analysis, dict):
        raise ValueError(f"report {path.name} has no analysis object")
    if not isinstance(analysis.get("findings", []), list):
        raise ValueError(f"report {path.name} has invalid findings")
    return payload, analysis


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, help="Destination JSON path")
    parser.add_argument("reports", nargs="+", help="Endpoint report JSON files")
    args = parser.parse_args()

    endpoints = []
    findings = []
    severity_counts = {name: 0 for name in SEVERITIES}
    assessed_total = 0
    not_assessed_total = 0
    for name in args.reports:
        path = pathlib.Path(name)
        payload, analysis = load_report(path)
        endpoint = {
            "host": payload.get("host", "unknown"),
            "platform": payload.get("platform", "unknown"),
            "generated": payload.get("generated"),
            "score": analysis.get("score"),
            "coverage_percent": analysis.get("coverage_percent"),
            "assessed_checks": analysis.get("assessed_checks", 0),
            "not_assessed_checks": analysis.get("not_assessed_checks", 0),
            # Keep only the basename; absolute collection paths can disclose internal layouts.
            "report": path.name,
        }
        endpoints.append(endpoint)
        assessed_total += int(endpoint["assessed_checks"] or 0)
        not_assessed_total += int(endpoint["not_assessed_checks"] or 0)
        for finding in analysis.get("findings", []):
            if not isinstance(finding, dict):
                continue
            item = dict(finding)
            item["host"] = endpoint["host"]
            item["platform"] = endpoint["platform"]
            findings.append(item)
            if item.get("severity") in severity_counts:
                severity_counts[item["severity"]] += 1

    scores = [item["score"] for item in endpoints if isinstance(item["score"], (int, float))]
    total_checks = assessed_total + not_assessed_total
    hosts = [str(item["host"]) for item in endpoints]
    result = {
        "schema_version": "1.1",
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "endpoint_count": len(endpoints),
        "scored_endpoint_count": len(scores),
        "average_score": round(sum(scores) / len(scores), 1) if scores else None,
        "assessed_check_count": assessed_total,
        "not_assessed_check_count": not_assessed_total,
        "coverage_percent": round((assessed_total / total_checks) * 100) if total_checks else 0,
        "duplicate_hosts": sorted({host for host in hosts if hosts.count(host) > 1}),
        "severity_counts": severity_counts,
        "endpoints": endpoints,
        "findings": findings,
    }
    output = pathlib.Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    previous_umask = os.umask(0o077)
    try:
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            if hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump(result, stream, ensure_ascii=False, indent=2)
                stream.write("\\n")
        except Exception:
            os.close(fd)
            raise
    finally:
        os.umask(previous_umask)
    if os.name == "posix":
        output.chmod(0o600)


if __name__ == "__main__":
    main()
