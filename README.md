# Incident Response and DFIR Lab

Eight incident investigations built around synthetic Windows, authentication, network, and file evidence. The lab includes a timeline builder and a worked report.

## Walkthrough

Start with the [phishing and credential-compromise scenario](scenarios/01-phishing-credential-compromise.md). Build its timeline and use the evidence to distinguish the initial report from observed account activity. Compare your conclusions and proposed containment with the [worked incident report](investigation-reports/IR-2026-11-30-001-phishing-credential-compromise.md).

Run these commands from the repository root with a Python virtual environment active.

```bash
python -m pip install -r requirements-dev.txt
python tools/timeline_builder.py --scenario 01
```

## Validation and scope

The local checks exercise evidence parsing and timeline construction. Findings are limited to the supplied synthetic artifacts.

[Testing notes](TESTING.md) · [CI runs](https://github.com/mizanurhtx/Incident-Response-and-DFIR-Lab/actions) · [Sources](SOURCES.md) · [License](LICENSE)
