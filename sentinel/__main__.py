import argparse
import json
import sys
from .engine import assess, drift, load_json

def main(argv=None):
    parser = argparse.ArgumentParser(description="Synthetic endpoint posture assessment")
    parser.add_argument("--policy", required=True)
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--previous")
    parser.add_argument("--output")
    parser.add_argument("--fail-on-findings", action="store_true")
    args = parser.parse_args(argv)
    try:
        policy, policy_hash = load_json(args.policy)
        evidence, evidence_hash = load_json(args.evidence)
        report = assess(policy, evidence)
        report["input_integrity"] = {"policy_sha256": policy_hash, "evidence_sha256": evidence_hash}
        if args.previous:
            previous, previous_hash = load_json(args.previous)
            report["drift"] = drift(assess(policy, previous), report)
            report["input_integrity"]["previous_sha256"] = previous_hash
        rendered = json.dumps(report, indent=2) + "\n"
        if args.output:
            from pathlib import Path
            with Path(args.output).open("x", encoding="utf-8") as f:
                f.write(rendered)
        else:
            print(rendered, end="")
        return 3 if args.fail_on_findings and (report["counts"]["fail"] or report["counts"]["unknown"]) else 0
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"Assessment error: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
