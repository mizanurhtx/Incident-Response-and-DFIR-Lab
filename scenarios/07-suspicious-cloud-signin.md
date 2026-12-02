# Scenario 07 — Suspicious Cloud Sign-In

**Incident ID:** IR-2026-11-30-007  
**Date (UTC):** 2026-11-30  
**Evidence status:** All evidence in this scenario is synthetic and created for training. No live incident was investigated.  
**Author:** Mizanur Rahman · Verification date: 2026-12-01

## 1. Background

At 19:05 UTC on 2026-11-30, the identity provider flagged a sign-in to the company's Microsoft 365 tenant by user s.patel (fictional, HR) from 203.0.113.78, a TEST-NET-3 address, immediately after 12 failed sign-in attempts. The sign-in succeeded, MFA was not challenged (the session presented a previously issued token, synthetic), and the account then accessed the HR shared mailbox and downloaded a file list. No endpoint alert fired — the entire activity is cloud-side. This scenario practises cloud/identity investigation: sign-in logs, impossible travel, token theft, and mailbox audit review.

## 2. Business Context

Northgate Logistics (~120 staff, fictional). s.patel works in HR and has access to employee records, payroll summaries, and the HR shared mailbox — sensitive personal data. A compromised HR account is therefore a data-protection incident as well as an identity incident. The company uses Microsoft 365 with conditional access policies that were, in the fictional scenario, not yet requiring MFA for all sign-ins from unfamiliar locations. Business impact in the synthetic scenario: unauthorised mailbox access; no confirmed data download beyond a file listing.

## 3. Initial Security Alert

**Identity provider alerts — 19:05–19:12 UTC:** (1) 'Password spray / brute force pattern — 12 failed sign-ins for s.patel in 6 minutes from 203.0.113.78'; (2) 'Successful sign-in from unfamiliar location — s.patel from 203.0.113.78, impossible travel vs. the user's 18:40 UTC sign-in from the office IP'; (3) 'Anomalous mailbox access — HR shared mailbox accessed, file list downloaded (synthetic audit record).' Severity: High. The account was disabled at 19:30 UTC in the synthetic timeline.

## 4. Synthetic Evidence

Synthetic evidence is in `evidence/auth-events.jsonl` (the 12 failed sign-ins — the file records representative rows, attempts 1, 6 and 12 — the successful sign-in from 203.0.113.78, and the earlier legitimate office sign-in for s.patel), `evidence/network-connections.csv` (no endpoint connection — the activity is cloud-side, and the file records that explicitly), and `evidence/timeline.csv` (18:40–19:30 UTC rows). No mailbox content is included; only audit-style summaries (mailbox accessed, file list downloaded) are recorded.

## 5. Relevant Logs

```
2026-11-30T18:40:12Z  IdP: successful sign-in, s.patel, office IP 198.51.100.23 (TEST-NET-2, synthetic office IP)
2026-11-30T18:58:03Z  IdP: failed sign-in #1, s.patel, source 203.0.113.78 (attempt 1 of 12, synthetic)
2026-11-30T19:04:41Z  IdP: failed sign-in #12, s.patel, source 203.0.113.78
2026-11-30T19:05:19Z  IdP: SUCCESSFUL sign-in, s.patel, source 203.0.113.78, MFA not challenged (token, synthetic)
2026-11-30T19:08:02Z  Exchange audit (synthetic): HR shared mailbox accessed by s.patel session
2026-11-30T19:11:47Z  SharePoint/OneDrive audit (synthetic): file list downloaded (names only, no content)
2026-11-30T19:30:00Z  Account s.patel disabled; sessions revoked (synthetic)
```
All timestamps UTC. The office IP 198.51.100.23 is TEST-NET-2 (RFC 5737, documentation range).

## 6. Indicators of Compromise

| Indicator | Type | Value | Note |
|---|---|---|---|
| 203.0.113.78 | IP | `203.0.113.78` | TEST-NET-3; synthetic sign-in source |
| evil-example.com | Domain | `evil-example.com` | Fictional related domain (same synthetic campaign) |
| s.patel | Account | Fictional HR user | Target of password-spray then successful sign-in |

No file hash is claimed: no attachment or binary is involved. The 'token' is a synthetic IdP record, not a real token value — no token string is included in this lab.

## 7. Investigation Objectives

1. Confirm whether the successful sign-in was the legitimate user or an attacker.
2. Determine how the attacker got in: password guessing (12 failures then success) vs. token use — and what each implies.
3. Establish what the session accessed (mailbox, file list) and whether data left the tenant.
4. Scope the impact: one account or a wider password-spray campaign against other accounts.
5. Recommend containment, recovery, and identity hardening.

## 8. Timeline

| Time (UTC) | Event |
|---|---|
| 18:40 | Legitimate sign-in from office IP 198.51.100.23 |
| 18:58–19:04 | 12 failed sign-ins from 203.0.113.78 |
| 19:05 | Successful sign-in from 203.0.113.78; MFA not challenged |
| 19:08 | HR shared mailbox accessed |
| 19:11 | File list downloaded (names only) |
| 19:30 | Account disabled, sessions revoked |

See `timelines/timeline-analysis.md` and `evidence/timeline.csv`.

## 9. Analyst Observations

- Impossible travel is the strongest single signal: the same account cannot legitimately sign in from the office and from an unfamiliar foreign IP 25 minutes apart.
- The 12 failures then a success look like password guessing, but the 'MFA not challenged (token)' note complicates it: a valid session token would not need password guessing. Both may be true (guessing against one factor, token use for another) or the record may reflect two overlapping attempts. The analyst should record the ambiguity rather than force a single story.
- The attacker went straight for the HR shared mailbox — targeted, not opportunistic browsing. That suggests the account was chosen for its HR access.
- A file *list* was downloaded, not file *contents* (per the synthetic audit record). The distinction matters for impact: listing is reconnaissance; content download would be data access.
- No endpoint alert fired because nothing happened on an endpoint. Cloud investigations live in IdP and mailbox audit logs; analysts who only check EDR will miss them.

## 10. Evidence Correlation

Office sign-in (18:40) → failed sign-ins from a new IP (18:58–19:04) → success from that IP (19:05) → mailbox access (19:08) → file-list download (19:11) is a single session chain in the IdP and audit logs. The auth-events file holds the first three links; the audit summaries hold the last two. The IP 203.0.113.78 recurs in Scenarios 02 and 04, tying this cloud event to the same fictional campaign. The absence of endpoint evidence is itself a finding: it confirms the activity was cloud-only.

## 11. MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Brute Force: Password Guessing | T1110.001 | 12 failed sign-ins then success from 203.0.113.78 |
| Valid Accounts: Cloud Accounts | T1078.004 | Attacker sign-in as s.patel (cloud account) |
| Steal Application Access Token | T1528 | Session token presented; MFA not challenged (synthetic) |
| Cloud Storage Object Discovery | T1619 | File-list download (names only) |

T1110 (parent) is the technique family; T1110.001 is the sub-technique for password guessing. T1528 is claimed only as the IdP record describes it — no token value is available.

## 12. Root Cause Analysis

**Immediate cause:** an attacker signed in to the HR user s.patel's cloud account from 203.0.113.78 after a password-guessing pattern, with MFA not challenged.
**Contributing causes:** (1) conditional access did not require MFA for sign-ins from unfamiliar locations; (2) no lockout or alert fired during the 12 failed attempts — detection came from the success, not the guessing; (3) the HR shared mailbox was accessible to the compromised account without additional control.
**Systemic cause:** identity is the perimeter for cloud services, and the fictional tenant's identity controls (MFA enforcement, impossible-travel response, failed-sign-in alerting) were not yet at the level the data sensitivity required.

## 13. Severity Assessment

**Severity: High.** An HR account with access to employee personal data was compromised and used to access the HR shared mailbox. No file contents were downloaded in the synthetic evidence (list only), which keeps this below Critical — but the data sensitivity means the assessment must be revisited if any content access is found in the audit logs, and a data-protection review is required regardless.

## 14. Containment Recommendations

1. Disable s.patel, revoke all sessions and refresh tokens, force a password reset (done 19:30 UTC in the synthetic timeline).
2. Block 203.0.113.78 and `evil-example.com` at identity, proxy, and firewall layers.
3. Review the full audit log for the session: mailbox items accessed, files listed, any sharing or forwarding rules created, any other accounts targeted from the same IP.
4. Check all accounts for failed sign-ins from 203.0.113.78 (password-spray scope).
5. Preserve IdP sign-in logs and mailbox audit logs with hashes, under chain of custody.

## 15. Recovery Recommendations

1. Re-enable the account only after password reset, phishing-resistant MFA enrolment, and a mailbox-rule audit.
2. Confirm no mailbox rules, forwarding, or sharing changes were made during the session; revert any found.
3. Notify HR leadership and, per policy, the data-protection owner; assess breach-notification obligations if content access is later found.
4. Enforce MFA for all users and add conditional-access rules for unfamiliar locations and impossible travel.
5. Monitor the account and the blocked IP for 30 days; alert on any sign-in from 203.0.113.78.

## 16. Lessons Learned

- Cloud incidents are identity incidents: the IdP sign-in log and mailbox audit log are the primary evidence, not the endpoint.
- Impossible travel is a high-fidelity signal — build the response playbook around it.
- Failed-sign-in alerting should fire *during* the guessing, not after the success. Twelve failures in six minutes should have paged someone.
- 'File list downloaded' vs. 'file contents downloaded' is a material distinction for impact. Read audit records precisely.
- MFA that can be bypassed by a token is not phishing-resistant MFA. Token-theft defences (conditional access, token-protection policies) belong in the hardening plan.

## 17. Final Incident Report Summary

On 2026-11-30, HR user s.patel's Microsoft 365 account (fictional) was compromised: 12 failed sign-ins from 203.0.113.78 (18:58–19:04 UTC) were followed by a successful sign-in from the same IP at 19:05 UTC, 25 minutes after a legitimate office sign-in (impossible travel). MFA was not challenged. The session accessed the HR shared mailbox (19:08) and downloaded a file list (19:11). The account was disabled at 19:30 UTC. MITRE mapping: T1110.001, T1078.004, T1528, T1619. Severity: High — sensitive HR data was in scope, but no file contents were downloaded in the synthetic evidence. Root cause: password guessing plus unenforced MFA for unfamiliar locations. Recovery: reset, MFA enforcement, mailbox-rule audit, and a data-protection review. No endpoint was involved; all activity was cloud-side.
