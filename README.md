# Incident Response and DFIR Lab

Eight incident investigations built around synthetic Windows, authentication, network, and file evidence. The lab includes a timeline builder and a worked report.

## Reproduce the timeline

Run `python tools/timeline_builder.py --scenario 01 --markdown` from the repository root. Expect 13 rows. Omitting the scenario returns 102 rows. Multiple sources can describe the same action, so count independent observations before drawing conclusions.

For a second case, copy only the relevant example files into a separate folder and run `python tools/timeline_builder.py path/to/case`. Supply `--dns-file path/to/dns.csv` to add that case’s DNS data. External folders never inherit the bundled DNS by default. Use ISO 8601 timestamps with `Z` or a UTC offset. Exit 1 means no matches. Exit 2 means an input error. Fix the indicated record and rerun before using the timeline.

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
