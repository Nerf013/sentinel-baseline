"""Evaluate explicitly supplied evidence; absent or invalid evidence is unknown."""
from __future__ import annotations
import hashlib
import json
from pathlib import Path
from typing import Any

SEVERITIES = {"low": 1, "medium": 3, "high": 5, "critical": 8}
OPS = {"eq", "gte", "lte", "contains"}
PLATFORMS = {"windows", "linux"}
MISSING = object()


def load_json(path: str | Path) -> tuple[Any, str]:
    data = Path(path).read_bytes()
    if len(data) > 5_000_000:
        raise ValueError("Input exceeds 5 MB")
    def unique(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ValueError(f"Duplicate JSON key: {key}")
            obj[key] = value
        return obj
    return json.loads(data, object_pairs_hook=unique,
                      parse_constant=lambda x: (_ for _ in ()).throw(ValueError(f"Nonfinite JSON: {x}"))), hashlib.sha256(data).hexdigest()


def validate_policy(policy: dict) -> list[dict]:
    if not isinstance(policy, dict) or policy.get("schema_version") != 1:
        raise ValueError("Expected policy schema_version 1")
    rules = policy.get("rules")
    if not isinstance(rules, list) or not rules:
        raise ValueError("Policy requires a nonempty rules list")
    seen = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("Each rule must be an object")
        for key in ("id", "title", "path", "severity", "op", "remediation", "reference"):
            if not isinstance(rule.get(key), str) or not rule[key].strip():
                raise ValueError(f"Invalid rule field: {key}")
        if rule["id"] in seen:
            raise ValueError("Duplicate rule ID")
        seen.add(rule["id"])
        if rule["severity"] not in SEVERITIES or rule["op"] not in OPS or "expected" not in rule:
            raise ValueError("Invalid severity, operator or expected value")
        if not all(rule["path"].split(".")):
            raise ValueError("Invalid evidence path")
        platforms = rule.get("platforms")
        if not isinstance(platforms, list) or not platforms or any(p not in PLATFORMS for p in platforms):
            raise ValueError("Invalid platforms")
        expected = rule["expected"]
        if rule["op"] in {"gte", "lte"} and type(expected) not in (int, float):
            raise ValueError("Numeric comparison requires numeric expected value")
        if rule["op"] == "contains" and type(expected) not in (str, int, bool):
            raise ValueError("Contains requires scalar expected value")
        if rule["op"] == "eq" and type(expected) not in (str, int, bool, float):
            raise ValueError("Equality requires scalar expected value")
    return rules


def value_at(record: dict, path: str):
    value = record
    for key in path.split("."):
        if not isinstance(value, dict) or key not in value:
            return MISSING
        value = value[key]
    return value


def evaluate(actual, op, expected):
    if actual is MISSING or actual is None:
        return "unknown", "missing evidence"
    if op == "eq":
        if type(actual) is not type(expected):
            return "unknown", "evidence type mismatch"
        matched = actual == expected
    elif op in {"gte", "lte"}:
        if type(actual) not in (int, float):
            return "unknown", "numeric evidence required"
        matched = actual >= expected if op == "gte" else actual <= expected
    else:
        if not isinstance(actual, list) or any(type(x) is not type(expected) for x in actual):
            return "unknown", "homogeneous list evidence required"
        matched = expected in actual
    return ("pass" if matched else "fail"), ("matches policy" if matched else "does not match policy")


def assess(policy: dict, evidence: dict) -> dict:
    rules = validate_policy(policy)
    if not isinstance(evidence, dict) or evidence.get("schema_version") != 1 or evidence.get("synthetic") is not True:
        raise ValueError("This release accepts explicitly synthetic schema_version 1 evidence only")
    if evidence.get("platform") not in PLATFORMS or not isinstance(evidence.get("asset_id"), str) or not evidence["asset_id"]:
        raise ValueError("Invalid asset identity or platform")
    if not isinstance(evidence.get("facts"), dict):
        raise ValueError("facts must be an object")
    checks = []
    for rule in rules:
        if evidence["platform"] not in rule["platforms"]:
            continue
        actual = value_at(evidence["facts"], rule["path"])
        status, reason = evaluate(actual, rule["op"], rule["expected"])
        checks.append({"id": rule["id"], "title": rule["title"], "severity": rule["severity"],
                       "status": status, "reason": reason, "reference": rule["reference"],
                       "remediation": rule["remediation"] if status != "pass" else None})
    counts = {s: sum(c["status"] == s for c in checks) for s in ("pass", "fail", "unknown")}
    total_weight = sum(SEVERITIES[c["severity"]] for c in checks)
    failed_weight = sum(SEVERITIES[c["severity"]] for c in checks if c["status"] == "fail")
    unknown_weight = sum(SEVERITIES[c["severity"]] for c in checks if c["status"] == "unknown")
    return {"schema_version": 1, "synthetic": True, "asset_id": evidence["asset_id"],
            "platform": evidence["platform"], "checks": checks, "counts": counts,
            "risk_bounds_pct": [round(100 * failed_weight / total_weight, 2),
                                round(100 * (failed_weight + unknown_weight) / total_weight, 2)] if total_weight else None,
            "evidence_coverage_pct": round(100 * (counts["pass"] + counts["fail"]) / len(checks), 2) if checks else 0.0}


def drift(before: dict, after: dict) -> list[dict]:
    if (before["asset_id"], before["platform"]) != (after["asset_id"], after["platform"]):
        raise ValueError("Drift requires matching asset and platform")
    old, new = [{x["id"]: x["status"] for x in report["checks"]} for report in (before, after)]
    if old.keys() != new.keys():
        raise ValueError("Drift requires identical applicable controls")
    return [{"id": key, "before": old[key], "after": new[key]}
            for key in sorted(old) if old[key] != new[key]]
