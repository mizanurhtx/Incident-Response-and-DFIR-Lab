# Security Policy

## Scope

This repository is a training lab for incident response and digital forensics. It contains documentation, synthetic logs, and analysis templates only. It contains no production code, no credentials, no real personal data, and no malware.

## Synthetic Data Only

- Every log line, event, hostname, username, IP address, domain, file hash, and email address in this lab is synthetic and invented for training.
- IP addresses 203.0.113.45 and 203.0.113.78 are TEST-NET-3 addresses (RFC 5737) reserved for documentation — they are not real attacker infrastructure.
- Domains `evil-example.com` and `mail-evil-example.com` are fictional. Do not treat them as real indicators; do not block, report, or investigate them as if they were live threats.
- Hash values labelled "synthetic" are invented hexadecimal strings. They are not hashes of any real file, benign or malicious.
- Usernames such as `j.doe`, `a.smith`, and `m.rahman-lab` are fictional lab accounts.

## What This Lab Must Never Be Used For

- Do not run any step in this lab against a production system or a live incident without the authorisation, scope, and legal basis that a real investigation requires.
- Do not execute real malware. Scenario 04 (simulated ransomware) uses harmless simulated events only — log entries and file-rename records — and encrypts no real data.
- Do not use the synthetic IOCs in this lab as blocking rules, threat-intelligence feeds, or detection content in a production environment. They would generate false positives and provide no protection.
- Do not copy the lab's example credentials, hostnames, or account names into a real environment.

## Lab Safety Rules

1. Build the lab in an isolated virtual machine with no access to production networks or data (see `lab-setup/lab-setup.md`).
2. Use host-only or NAT networking for the lab VM; do not bridge it to a corporate or home production network.
3. Take a VM snapshot before starting an exercise and revert or rebuild after finishing.
4. Do not disable endpoint protection on a host machine. Only work inside the isolated lab VM.
5. Delete or revert lab VMs and synthetic evidence when the exercise is complete, per the cleanup steps in `lab-setup/lab-setup.md`.

## Reporting a Vulnerability

If you find a security issue in this repository itself (for example, an accidentally included real credential, a link to a live malicious resource, or a script that could harm a system), please report it by opening an issue in the repository or contacting the maintainer, Mizanur Rahman, through the portfolio contact channel. Do not open a public issue containing sensitive details; describe the issue in general terms and the maintainer will follow up.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.0.0   | Yes — current release |

## Disclosure

This lab was verified on 2026-12-01. No live incident data was used. No real incident was investigated in the preparation of this lab.
