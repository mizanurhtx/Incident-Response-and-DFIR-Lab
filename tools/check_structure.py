#!/usr/bin/env python3
"""Check every scenario in scenarios/ has all 17 required sections.

This is a structure check only. It does not judge whether a scenario is
realistic, correct, or usable as training — the scenarios are synthetic
and were not run against a live incident (see TESTING.md). What it does
catch: a section accidentally deleted, renamed, or reordered during an
edit.

Usage:
    python tools/check_structure.py
Exit code 0 when every scenario matches, 1 otherwise.
"""

import os
import sys

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCENARIOS_DIR = os.path.join(BASE, "scenarios")

# The 17 sections, in order. Keep in sync with the scenario template.
EXPECTED = [
    "## 1. Background",
    "## 2. Business Context",
    "## 3. Initial Security Alert",
    "## 4. Synthetic Evidence",
    "## 5. Relevant Logs",
    "## 6. Indicators of Compromise",
    "## 7. Investigation Objectives",
    "## 8. Timeline",
    "## 9. Analyst Observations",
    "## 10. Evidence Correlation",
    "## 11. MITRE ATT&CK Mapping",
    "## 12. Root Cause Analysis",
    "## 13. Severity Assessment",
    "## 14. Containment Recommendations",
    "## 15. Recovery Recommendations",
    "## 16. Lessons Learned",
    "## 17. Final Incident Report Summary",
]


def headings(path):
    with open(path, encoding="utf-8") as f:
        return [line.strip() for line in f if line.startswith("## ")]


def main():
    files = sorted(
        f for f in os.listdir(SCENARIOS_DIR) if f.endswith(".md")
    )
    if len(files) != 8:
        print(f"FAIL: expected 8 scenarios in scenarios/, found {len(files)}")
        return 1

    failures = 0
    for name in files:
        path = os.path.join(SCENARIOS_DIR, name)
        found = headings(path)
        if found == EXPECTED:
            print(f"OK   {name} ({len(found)} sections)")
            continue
        failures += 1
        missing = [h for h in EXPECTED if h not in found]
        extra = [h for h in found if h not in EXPECTED]
        print(f"FAIL {name}")
        for h in missing:
            print(f"     missing section: {h}")
        for h in extra:
            print(f"     unexpected section: {h}")
        if not missing and not extra:
            print("     sections present but in the wrong order")

    if failures:
        print(f"\n{failures} scenario(s) failed the structure check.")
        return 1
    print(f"\nAll {len(files)} scenarios have the 17 required sections.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
