# Sentinel Baseline

Offline endpoint posture assessment and configuration-drift analysis using explicitly synthetic Windows/Linux evidence. Independent lab project. No system discovery, live telemetry collection, remediation execution or employer-derived material is included.

## Quick start (Python 3.11+; no third-party dependencies)

```sh
python -m sentinel --policy policies/baseline.json --evidence fixtures/windows-drifted.json --previous fixtures/windows-good.json
python -m unittest discover -s tests -v
```

Use `--output report.json` to create a new report (existing files are never overwritten), and `--fail-on-findings` for CI gates: 0 success, 2 invalid input or I/O error, 3 findings or unknown evidence.

## Architecture

Synthetic JSON -> strict policy/evidence validation -> typed rule evaluator -> status + weighted risk bounds -> optional previous/current drift + input SHA-256 provenance.

The 10 illustrative controls cover authentication, logging, firewalls, patch age, encryption and recovery. Each platform has nine applicable checks. Missing or wrong-type evidence is unknown rather than silently compliant. Risk bounds represent known-failed severity weight and known-failed-plus-unknown weight divided by applicable weight; this is an illustrative prioritization metric, not estimated compromise probability or compliance certification. Evidence coverage is the percentage of applicable controls with determinate results.

Policy thresholds are lab design choices. NIST CSF 2.0 labels are broad outcome associations, not a validated control crosswalk. Reference: https://www.nist.gov/cyberframework

## Scope and limitations

This version has no native endpoint collectors, intentionally accepts only synthetic fixtures, and trusts the supplied synthetic flag rather than verifying provenance. SHA-256 identifies input bytes; it does not authenticate the source. No raw values are emitted in findings. Asset identifiers are still included; never provide real identifiers. Test and inspect before any use beyond this lab. Future read-only collectors require separate review.

The fixture examples are intentionally fictional; the failing example has two known failures and one unknown. The historical comparison is between synthetic states, not fabricated commit timestamps.

Development note: This independent lab was developed with AI assistance and is intended for review and reproducible testing.
