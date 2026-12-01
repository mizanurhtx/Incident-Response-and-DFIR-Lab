# Scenario 06 — Privilege Escalation

**Incident ID:** IR-2026-11-30-006  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

At 18:10 UTC on 2026-11-30, the SIEM flagged a standard user account, k.lee (fictional, Warehouse), being granted administrator-equivalent privileges on host WKSTN-063, followed by the creation of a new local administrator account. No change ticket authorised either action. The sequence — a low-privilege user gaining high privileges, then creating a persistent admin account — is a privilege-escalation pattern. This scenario practises Windows privilege-event analysis (4672, 4720, 4697/7045) and the distinction between legitimate admin work and escalation.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). k.lee is a warehouse operative with a standard user account and no admin rights; their work does not require privilege changes. WKSTN-063 is a shared warehouse workstation. An unauthorised admin account on a shared workstation is a persistence and lateral-movement risk for the whole warehouse floor. The fictional organisation has no standing process for warehouse staff to hold admin rights, so any such grant is anomalous by policy.

## 3. Initial Security Alert

**SIEM alerts — 18:10–18:12 UTC:** (1) 'Special privileges assigned — user k.lee, event 4672, host WKSTN-063, no matching change ticket'; (2) 'New user account created — `svc_backup2` (local administrator), event 4720, created by k.lee, host WKSTN-063'; (3) 'Service installed — event 7045, service `BackupHelper` (synthetic), host WKSTN-063.' Severity: High. The account `svc_backup2` and the service name both mimic legitimate backup infrastructure.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/windows-events.jsonl` (4672, 4720, 4697/7045 events for WKSTN-063) and `evidence/timeline.csv` (18:00–18:45 UTC rows). The `auth-events.jsonl` file contains the corresponding logon records for k.lee. All account names, service names, and timestamps are synthetic.

## 5. Relevant Logs

```
2026-11-30T18:02:33Z  Windows 4624: logon, user k.lee, WKSTN-063, type 2 (interactive)
2026-11-30T18:08:14Z  Windows 4688: suspicious process (synthetic) spawns from a warehouse application context
2026-11-30T18:10:05Z  Windows 4672: special privileges assigned to k.lee (SeDebugPrivilege, SeTakeOwnershipPrivilege — synthetic)
2026-11-30T18:11:27Z  Windows 4720: user account 'svc_backup2' created by k.lee, added to Administrators
2026-11-30T18:12:40Z  Windows 7045 / 4697: service 'BackupHelper' installed (synthetic)
2026-11-30T18:15:00Z  SIEM: correlated alert — privilege escalation pattern on WKSTN-063
```
All timestamps UTC. Full structured events are in `evidence/windows-events.jsonl`.

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| svc_backup2 | Username | `svc_backup2` | Fictional unauthorised local admin account |
| BackupHelper | Service name | `BackupHelper` | Fictional service (synthetic persistence) |
| k.lee + 4672 | Account / event | Standard user granted special privileges | No change ticket |

No IP, domain, or hash IOC is claimed for this scenario: the synthetic evidence shows local privilege abuse with no network destination and no identified binary. Do not invent network or hash IOCs for it.

## 7. Investigation Objectives

1. Confirm whether the privilege grant and account creation were authorised.
2. Determine how the standard user obtained elevated privileges (technique — see Root Cause Analysis for what is and is not established).
3. Identify all persistence created (account, service, any other).
4. Scope the impact: was the new admin account used, and did activity spread beyond WKSTN-063?
5. Recommend containment, eradication, and privilege hardening.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 18:02 | k.lee logs on to WKSTN-063 (interactive) |
| 18:08 | Suspicious process spawns (synthetic) |
| 18:10 | Special privileges assigned to k.lee (4672) |
| 18:11 | Local admin account `svc_backup2` created (4720) |
| 18:12 | Service `BackupHelper` installed (7045) |
| 18:15 | SIEM correlated alert |
| 18:30 | Host isolated; `svc_backup2` disabled (synthetic) |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- The sequence is the finding: privilege grant → account creation → service installation within ~2 minutes is an escalation-and-persistence chain, not three independent admin actions.
- The names are camouflage: `svc_backup2` and `BackupHelper` look like legitimate backup infrastructure. Analysts should check account creation dates, creators, and group memberships — not names.
- Event 4672 alone is noisy (it fires for legitimate admins too). Its value here comes from the *user*: a standard warehouse account should never trigger it.
- No logon by `svc_backup2` appears in the synthetic evidence. That means the account was created but not yet used — a window for containment before it becomes active.
- The escalation technique itself (which vulnerability or misconfiguration was exploited) is not shown in the synthetic evidence; see Root Cause Analysis.

## 10. Evidence Correlation

Logon (4624) → suspicious process (4688) → privilege assignment (4672) → account creation (4720) → service installation (7045) on one host, one user, within 10 minutes. The Windows Security log alone tells this story, which is why Windows event fluency matters: no EDR alert was needed to see the chain. The absence of a change ticket (checked against the fictional ITSM record) is the authorisation evidence. The auth-events file corroborates the logon and shows no prior admin activity for k.lee.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Exploitation for Privilege Escalation | T1068 | Claimed as the *category* for the escalation; the specific exploited vulnerability is **not** established in the synthetic evidence |
| Create Account: Local Account | T1136.001 | `svc_backup2` created via event 4720 |
| System Services: Service Execution | T1569.002 | `BackupHelper` service installed (7045) |
| Valid Accounts | T1078 | Potential future use of `svc_backup2` — not yet observed; listed as a risk, not a finding |

T1068 is used here only as the escalation category. A real report would name the specific vulnerability or misconfiguration once identified; this synthetic scenario does not invent one.

## 12. Root Cause Analysis

**Immediate cause:** a standard user account obtained administrator-equivalent privileges on WKSTN-063 and created a persistent admin account and service.
**Not established:** the exact escalation technique (which vulnerability, token abuse, or misconfiguration was used). The synthetic evidence shows the *result* (4672) but not the *mechanism*. This is recorded as an open question, not filled in by assumption.
**Contributing causes:** (1) the warehouse application context allowed a suspicious process to spawn; (2) no alert fired on the first privilege grant alone — detection required the correlated chain; (3) local-admin creation was not blocked for standard users by policy enforcement.
**Systemic cause:** least-privilege enforcement and privilege-escalation detection were detective rather than preventive on shared workstations.

## 13. Severity Assessment

**Severity: High.** An unauthorised local administrator account and a persistence service were created on a shared workstation. No use of the new account, lateral movement, or data access was observed in the synthetic evidence, which keeps this below Critical — but the account's existence is a live persistence mechanism until removed, so urgency remains high until eradication is confirmed.

## 14. Containment Recommendations

1. Isolate WKSTN-063 (done 18:30 UTC in the synthetic timeline).
2. Disable and then delete the `svc_backup2` account; disable the `BackupHelper` service; preserve their configuration and creation records as evidence.
3. Reset the credentials of k.lee and review the account's activity for 30 days prior.
4. Search the fleet for the account name, service name, and any 4672 events for standard users.
5. Preserve the Windows Security log and a forensic image under chain of custody before cleaning.

## 15. Recovery Recommendations

1. Remove the account and service, then verify removal (re-query local users/groups and services).
2. Reimage WKSTN-063 from known-good media given the unknown escalation mechanism.
3. Review local-admin membership across all shared workstations; remove unauthorised members.
4. Add a SIEM rule: 4672 for any non-admin user, and 4720 for any account created outside the ITSM change process.
5. Monitor for re-creation of the account or service for 30 days.

## 16. Lessons Learned

- Privilege events are only meaningful with identity context: 4672 for an admin is routine; 4672 for a warehouse operative is an incident.
- Camouflaged names (`svc_backup2`, `BackupHelper`) defeat name-based review. Check creators, dates, and group memberships.
- A privilege-escalation chain is detected by correlation (logon → process → 4672 → 4720 → service), not by any single event.
- The mechanism matters: until the escalation technique is identified, the same path may still be open on other hosts. 'Account removed' is not 'vulnerability closed'.
- Shared workstations need the same privilege controls as any other host — 'shared' is not a reason for weaker control.

## 17. Final Incident Report Summary

On 2026-11-30, standard user k.lee (fictional) was granted special privileges (event 4672) on shared workstation WKSTN-063, then created a local administrator account `svc_backup2` (event 4720) and installed a service `BackupHelper` (event 7045) — a privilege-escalation and persistence chain (MITRE T1068 as category, T1136.001, T1569.002). The SIEM correlated the chain at 18:15 UTC; the host was isolated at 18:30 and the account disabled. No use of the new account or lateral movement was observed in the synthetic evidence. The exact escalation mechanism was not established in the synthetic evidence and is an open question. Recovery: remove persistence, reimage the host, audit local-admin membership fleet-wide, and alert on 4672 for non-admin users.
