# Changelog

All notable changes to the Incident Response and DFIR Lab are documented here.
Dates are in UTC. Verification date: 2026-12-01.

## [1.0.0] — 2026-12-01

### Added
- Initial release of the Incident Response and DFIR Lab.
- `README.md` with 18 sections, including Mermaid diagrams for the IR workflow and evidence handling / chain of custody.
- Eight incident scenarios in `scenarios/` (01–08), each with 17 sections:
  - 01 Phishing / credential compromise
  - 02 Malware on a Windows endpoint
  - 03 Suspicious PowerShell
  - 04 Simulated ransomware (harmless simulated events only)
  - 05 Suspicious outbound network activity
  - 06 Privilege escalation
  - 07 Suspicious cloud sign-in
  - 08 Data exfiltration indicators
- Synthetic, parseable evidence in `evidence/` and `datasets/`:
  - `windows-events.jsonl`, `auth-events.jsonl`, `network-connections.csv`,
    `file-metadata.csv`, `timeline.csv` — timestamps in the 2026-11-30 range,
    IOCs consistent with the scenario files.
- `timelines/timeline-analysis.md` — timeline method, UTC / clock-skew guidance, and per-scenario timeline tables.
- `lab-setup/lab-setup.md` — free-tools-only lab setup, isolated-VM guidance, no-malware-execution rule, cleanup steps.
- `lab-setup/tools.md` — tool inventory with purpose, license, and cost.
- `investigation-reports/IR-2026-11-30-001-phishing-credential-compromise.md` — full example final incident report for Scenario 1.
- `TESTING.md` — honest status classifications (implemented-and-tested vs. lab-execution documentation only).
- `SECURITY.md` — security policy, synthetic-data statement, and vulnerability-reporting guidance.
- `SOURCES.md` — sources with title, publisher, URL, section, access date 2026-12-01, and the claim each supports.

### Notes
- All evidence, logs, hostnames, user accounts, IP addresses, domains, and hashes in this lab are synthetic and created for training only.
- The lab was not run against a live incident. No real malware is included and no malware is executed anywhere in this lab.
- IP addresses 203.0.113.45 and 203.0.113.78 are from TEST-NET-3 (RFC 5737, reserved for documentation). Domains `evil-example.com` and `mail-evil-example.com` are fictional example domains. Hash values labelled "synthetic" are invented hex strings, not hashes of real files.
