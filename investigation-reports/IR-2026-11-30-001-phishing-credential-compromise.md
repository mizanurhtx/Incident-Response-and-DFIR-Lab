# Final Incident Report — IR-2026-11-30-001

## Phishing / Credential Compromise — j.doe (fictional)

| Field | Value |
|---|---|
| Incident ID | IR-2026-11-30-001 |
| Date (UTC) | 2026-11-30 |
| Status | Closed — contained and recovered |
| Severity | High |
| Author | Mizanur Rahman |
| Verification date | 2026-12-01 |
| Evidence status | All evidence synthetic and created for training. No live incident was investigated. |

## 1. Executive Summary

On 2026-11-30, a finance user (j.doe, fictional) at Northgate Logistics (fictional, ~120 staff) entered their credentials on a phishing page impersonating the IT helpdesk. The credentials were used about 50 minutes later from an unfamiliar IP address (203.0.113.45, TEST-NET-3) to sign in as j.doe and send 14 phishing emails from the compromised mailbox. The SOC correlated email-gateway, proxy, identity-provider, and Exchange evidence, confirmed credential compromise, and contained the incident within about 40 minutes of detection. No payment fraud, data theft, or malware was observed. The root cause was a captured password combined with MFA not being enforced for this user. The account was secured, the phishing domains were blocked, and the outbound mail was purged. The single most important preventive action is to enforce phishing-resistant MFA for all users.

## 2. Timeline (UTC)

| Time (UTC) | Event |
|---|---|
| 08:02 | Phishing email delivered to j.doe from `helpdesk@mail-evil-example.com` |
| 08:14 | j.doe clicks the link; visits `https://mail-evil-example.com/verify` |
| 08:15 | Credentials entered on the phishing page (synthetic) |
| 09:05 | Attacker sign-in as j.doe from 203.0.113.45 (MFA not challenged — session token) |
| 09:10 | SOC opens incident IR-2026-11-30-001 (email-gateway + identity alerts correlated) |
| 09:20 | 14 outbound phishing emails sent from j.doe's mailbox |
| 09:45 | Account disabled, all sessions revoked, password reset forced |
| 10:15 | Domains `mail-evil-example.com` and `evil-example.com` blocked; outbound mail purged/recalled |

Full master timeline: `evidence/timeline.csv`. Method: `timelines/timeline-analysis.md`.

## 3. Findings

1. **Credential capture confirmed.** Proxy logs show the click and form submission to `mail-evil-example.com/verify`; the identity-provider log shows a successful sign-in from 203.0.113.45 about fifty minutes after the user's legitimate office sign-in. The two events are linked by user, timeframe, and the phishing domain.
2. **Unauthorised use confirmed.** The 09:05 sign-in came from an unfamiliar IP (impossible travel vs. the office sign-in) and was followed by 14 outbound phishing emails — behaviour the legitimate user does not exhibit.
3. **Propagation attempted, contained.** The 14 outbound messages reused the same lure. Recipients were notified and the messages purged. No recipient credential compromise was confirmed in the synthetic evidence; recipient follow-up is listed under Open Questions.
4. **No malware involved.** EDR on WKSTN-014 reported no malware; browser history corroborates the phishing URL. The compromise was credential-only, which is why the identity alert — not an endpoint alert — was the decisive detection.
5. **Control gaps.** (a) The email-gateway rule for the impersonating domain had not been updated when the message was delivered. (b) MFA was not enforced for this user, so a captured password alone granted access. (c) No alert existed for an outbound-mail burst from a single user.

### MITRE ATT&CK Mapping

| Technique | ID | Evidence |
|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Email with link to credential-capture page |
| Valid Accounts | T1078 | Attacker sign-in as j.doe |
| Steal Application Access Token | T1528 | Session token used; MFA not challenged (synthetic IdP record) |
| Internal Spearphishing | T1534 | 14 outbound phishing emails from the compromised mailbox |

## 4. Impact

- **Accounts affected:** 1 (j.doe).
- **Systems affected:** 1 mailbox; 1 workstation (WKSTN-014, no malware found).
- **Data:** No data theft or payment fraud observed in the synthetic evidence. No file contents were accessed.
- **Business disruption:** Minimal — the user was without email access for the duration of the account disablement (09:45 until re-enablement after reset and MFA enrolment).
- **Propagation:** 14 phishing emails sent; recipients notified. No confirmed secondary compromise.

## 5. Containment

Completed during the incident (synthetic timeline):

1. Account disabled, sessions/tokens revoked, password reset forced (09:45 UTC).
2. Domains `mail-evil-example.com` and `evil-example.com` blocked at the email gateway, proxy, and DNS layer (10:15 UTC).
3. The 14 outbound phishing messages purged/recalled from recipient mailboxes; recipients notified.
4. Phishing email (headers), IdP sign-in logs, proxy logs, and mailbox audit logs preserved with hashes under chain of custody.
5. WKSTN-014 was **not** reimaged: no malware was found and the evidence was preserved. Reimaging was held as a conditional step if malware were later found.

## 6. Eradication and Recovery

1. Account re-enabled only after password reset, MFA enrolment, and a mailbox audit (no attacker-created inbox rules or forwarding found in the synthetic record).
2. Thirty-day sign-in history reviewed for earlier misuse — none found in the synthetic evidence.
3. Finance confirmed no payment or payroll changes were made from the account.
4. Host returned to service after the EDR scan was confirmed clean.
5. Monitoring: the account and the blocked domains are monitored for 30 days; any sign-in from 203.0.113.45 alerts immediately.

## 7. Root Cause

**Immediate cause:** j.doe entered credentials on a lookalike sign-in page after clicking a phishing link.
**Contributing causes:** the gateway rule for the impersonating domain was out of date; MFA was not enforced for this user; the lookalike page was convincing.
**Systemic cause:** phishing-resistant MFA and gateway-rule freshness were not uniformly enforced. The root cause is not 'the user clicked' — user clicks are expected. The control failure is that a single captured password granted access equivalent to the legitimate user.

## 8. Recommendations

| # | Recommendation | Priority | Owner (fictional) |
|---|---|---|---|
| 1 | Enforce phishing-resistant MFA for all users, starting with Finance and HR | High | IT Security |
| 2 | Add an outbound-mail-burst alert (e.g. >10 messages in 10 minutes from a single user) | High | SOC |
| 3 | Review and accelerate email-gateway rule updates; add a rule-review step when a phishing email is reported | Medium | Email Admin |
| 4 | Run a targeted phishing simulation for Finance, followed by short refresher training that rewards fast reporting — including after clicking | Medium | IT Security |
| 5 | Add impossible-travel alerting with an automated session-revocation playbook | Medium | SOC |
| 6 | Publish a one-page 'I clicked a phishing link — what to do' guide and put the reporting button in the email client | Low | IT Security |

## 9. Open Questions

1. Did any of the 14 recipients click the link or enter credentials? Recipient follow-up was started but is not closed in the synthetic record — in a real incident this would remain open until every recipient is checked.
2. Was the session token used by the attacker obtained from the phishing page, or from an earlier compromise? The synthetic IdP record states a token was presented; its origin is not established.
3. How long had the gateway rule been out of date, and were other users sent the same lure? A gateway-rule audit is recommended (Recommendation 3).

## 10. Lessons Learned

- MFA enforcement is the highest-value control: with phishing-resistant MFA, the captured password alone would not have granted access.
- User reporting worked — the user reported the email even after clicking. Reinforce that reporting quickly is the right behaviour; do not punish it.
- The investigation needed four log sources to prove the chain. Multi-source correlation, not single-log triage, is the skill to practise.
- Outbound-mail burst detection is a cheap, high-value detection to add.

## 11. Evidence Log (Chain of Custody — Synthetic)

| Item | Source | Hash (SHA-256, synthetic record) | Collected (UTC) |
|---|---|---|---|
| Phishing email headers | Email gateway | Recorded in case file (synthetic) | 2026-11-30 09:10 |
| IdP sign-in logs (j.doe) | Identity provider | Recorded in case file (synthetic) | 2026-11-30 09:10 |
| Proxy logs (WKSTN-014) | Proxy | Recorded in case file (synthetic) | 2026-11-30 09:15 |
| Exchange mailbox audit | Exchange | Recorded in case file (synthetic) | 2026-11-30 09:20 |
| `evidence/auth-events.jsonl` | Lab evidence file | Validate with `python3` per `TESTING.md` | 2026-12-01 |
| `evidence/windows-events.jsonl` | Lab evidence file | Validate with `python3` per `TESTING.md` | 2026-12-01 |

All evidence is synthetic. Hashes of the lab evidence files are verified by re-running the validation commands in `TESTING.md`, not by the placeholder values in this table.

---

*End of report IR-2026-11-30-001. All evidence synthetic. No live incident was investigated.*
