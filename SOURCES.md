# Sources

Verification / access date for every entry: **2026-12-01**. All URLs were checked as publicly available reference material on that date. No source was used to import live threat data; all evidence in this lab is synthetic.

## 1. NIST SP 800-61 Rev. 3 — Computer Security Incident Handling Guide

- **Title:** NIST Special Publication 800-61 Revision 3, *Computer Security Incident Handling Guide*
- **Publisher:** National Institute of Standards and Technology (NIST)
- **URL:** https://csrc.nist.gov/pubs/sp/800/61/r3/final
- **Section used:** Incident response life cycle — Preparation; Detection and Analysis; Containment, Eradication, and Recovery; Post-Incident Activity; and the incident severity / prioritisation guidance.
- **Access date:** 2026-12-01
- **What claim it supports:** The four-phase IR workflow in `README.md`, the phase structure and severity-assessment approach used in every scenario in `scenarios/`, and the containment / recovery / lessons-learned structure of the example final report in `investigation-reports/`.

## 2. NIST SP 800-86 — Guide to Integrating Forensic Techniques into Incident Response

- **Title:** NIST Special Publication 800-86, *Guide to Integrating Forensic Techniques into Incident Response*
- **Publisher:** National Institute of Standards and Technology (NIST)
- **URL:** https://csrc.nist.gov/pubs/sp/800/86/final
- **Section used:** Forensic process phases (collection, examination, analysis, reporting); handling of volatile vs. non-volatile data; evidence handling and chain-of-custody considerations.
- **Access date:** 2026-12-01
- **What claim it supports:** The evidence-handling and chain-of-custody diagram and procedures in `README.md`, the evidence-correlation and timeline method in `timelines/timeline-analysis.md`, and the order-of-volatility reasoning in `lab-setup/lab-setup.md`.

## 3. MITRE ATT&CK — Enterprise Matrix and Techniques

- **Title:** MITRE ATT&CK® Enterprise Matrix
- **Publisher:** The MITRE Corporation
- **URL:** https://attack.mitre.org/matrices/enterprise/
- **Section used:** Enterprise tactics and techniques, including T1566.001 (Spearphishing Attachment), T1110 (Brute Force), T1059.001 (PowerShell), T1486 (Data Encrypted for Impact), T1071.001 (Web Protocols), T1068 (Exploitation for Privilege Escalation), T1078 (Valid Accounts), and T1048 (Exfiltration Over Alternative Protocol).
- **Access date:** 2026-12-01
- **What claim it supports:** Every MITRE ATT&CK mapping table in the eight scenario files. Only technique IDs the author is confident about are used; no technique is asserted beyond the behaviour described in the synthetic evidence.

## 4. CISA — Incident Response Guidance and Cybersecurity Best Practices

- **Title:** CISA Cybersecurity Guidance — Incident Response and related best-practice pages
- **Publisher:** Cybersecurity and Infrastructure Security Agency (CISA), U.S. Department of Homeland Security
- **URL:** https://www.cisa.gov/topics/cybersecurity-best-practices
- **Section used:** Incident response preparation, phishing and credential-compromise response, and ransomware guidance overview pages.
- **Access date:** 2026-12-01
- **What claim it supports:** The containment and recovery recommendations in the scenarios (credential reset, MFA enforcement, isolation of affected hosts, backup verification before recovery) and the "do not pay / verify backups" framing in Scenario 04.

## 5. SANS DFIR Guidance — Digital Forensics and Incident Response

- **Title:** SANS Institute — Digital Forensics and Incident Response (DFIR) guidance and white papers
- **Publisher:** SANS Institute
- **URL:** https://www.sans.org/white-papers/?focus-area=372
- **Section used:** DFIR process guidance, Windows forensic artefacts (Event Logs, Prefetch, Amcache, Shimcache), memory-forensics concepts, and timeline-analysis practice.
- **Access date:** 2026-12-01
- **What claim it supports:** The Windows artefact choices in `evidence/windows-events.jsonl` and `datasets/file-metadata.csv`, the timeline-analysis method in `timelines/timeline-analysis.md`, and the analyst-observation style used across the scenarios.

## 6. Microsoft Learn — Windows Security Event Log and Sysmon Documentation

- **Title:** Microsoft Learn — Windows security auditing, Event Log reference, and Sysinternals Sysmon documentation
- **Publisher:** Microsoft
- **URL:** https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/basic-security-audit-events
- **Section used:** Windows Security event IDs — 4624 (successful logon), 4625 (failed logon), 4672 (special privileges assigned), 4688 (new process created), 4698 (scheduled task created), 4720 (user account created), 7045 (service installed, System log); and Sysmon event IDs 1 (process creation), 3 (network connection), 11 (file creation).
- **Access date:** 2026-12-01
- **What claim it supports:** The event IDs, field names, and meanings used in `evidence/windows-events.jsonl`, `evidence/auth-events.jsonl`, and every scenario's "relevant logs" section. Event IDs are used with their standard Microsoft meanings; all event contents are synthetic.

## 7. Sysmon Official Documentation (Microsoft Sysinternals)

- **Title:** Sysmon — System Monitor (Sysinternals) documentation
- **Publisher:** Microsoft (Sysinternals)
- **URL:** https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
- **Section used:** Sysmon overview, event types (ProcessCreate, NetworkConnect, FileCreate), and configuration-file concepts.
- **Access date:** 2026-12-01
- **What claim it supports:** The Sysmon configuration guidance in `lab-setup/lab-setup.md` and the Sysmon-style fields in the synthetic evidence. The lab recommends the SwiftOnSecurity public Sysmon configuration as a starting point and links to it from the lab-setup file.

## 8. Wireshark Official Documentation

- **Title:** Wireshark User's Guide and documentation
- **Publisher:** Wireshark Foundation
- **URL:** https://www.wireshark.org/docs/
- **Section used:** Packet capture concepts, display filters, and analysis of DNS / HTTP / TLS traffic.
- **Access date:** 2026-12-01
- **What claim it supports:** The network-analysis steps in `lab-setup/lab-setup.md` and the network-connection evidence in `evidence/network-connections.csv` (fields such as protocol, destination port, and byte counts follow Wireshark-visible concepts).

## 9. Autopsy Official Documentation

- **Title:** Autopsy User Documentation
- **Publisher:** Sleuth Kit Labs / Basis Technology (Autopsy is open source)
- **URL:** https://www.autopsy.com/documentation/
- **Section used:** Disk-image ingest, file-system analysis, timeline generation, and keyword search.
- **Access date:** 2026-12-01
- **What claim it supports:** The disk-forensics workflow in `lab-setup/lab-setup.md` and the file-metadata fields in `evidence/file-metadata.csv` (paths, sizes, MAC times, synthetic hash values).

## 10. Volatility 3 Official Documentation

- **Title:** Volatility 3 Documentation
- **Publisher:** Volatility Foundation
- **URL:** https://volatility3.readthedocs.io/
- **Section used:** Memory-forensics workflow, `windows.pslist`, `windows.netscan`, and `windows.cmdline` plugin concepts.
- **Access date:** 2026-12-01
- **What claim it supports:** The memory-forensics steps in `lab-setup/lab-setup.md` and the analyst observations in Scenario 02 and Scenario 03 about what a memory image would be expected to show. No real memory image is included in this lab.
