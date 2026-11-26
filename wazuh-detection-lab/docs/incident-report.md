# Incident report: brute force against j.okafor

**Status:** contained in the lab. **Severity:** High. **Date:** 24 Nov 2026 (synthetic data, UTC).

## Summary
At 10:00:00 a single address (203.0.113.50) began guessing the password for j.okafor. Rule 100102 raised
a level 10 alert 40 s after the first failure. At 10:01:40 the guesses succeeded and rule 100104
raised a level 12 alert. A new-country alert (100105) fired on the same sign-in because Russia is outside the baseline.
Treat the account as compromised.

## Timeline
| Time (UTC) | Event |
|---|---|
| 10:00:00 | First failed sign-in for j.okafor from 203.0.113.50 (Moscow, python-requests) |
| 10:00:40 | Rule 100102 (level 10): Brute force: repeated failures for j.okafor from 203.0.113.50 |
| 10:01:40 | Final event of the case: the successful sign-in that completed the compromise |
| 10:01:40 | Rule 100104 (level 12): Successful sign-in for j.okafor after brute force from 203.0.113.50 |
| 10:01:40 | Rule 100105 (level 8): Successful sign-in for j.okafor from non-baseline country RU |

## Analysis
- 12 failures in 88 s is about one every 8 s, far faster than a person typing. The user agent `python-requests` points to a script.
- The success came 12 s after the last failure, from the same address. This is not the typo pattern in case C01.
- ATT&CK: T1110.001 Password Guessing, then T1078 Valid Accounts.

## Response (NIST SP 800-61: containment, eradication, recovery)
1. Contain: block 203.0.113.50 and revoke all active sessions for j.okafor.
2. Eradicate: reset the password; review mailbox rules and recently added MFA devices.
3. Recover: restore access after the user verifies through a second channel. Enforce MFA on the account.
4. Scope: search for other sign-ins from 203.0.113.50 over the past 30 days.

## Detection finding
The first test run missed case C05, a slow spray. Ruleset v1 used a 300 s window and the attacker waited 360 s between
guesses, so rule 100103 never fired (expected 100103, actual none). Widening the window to 1800 s in v2 detects it, with
a time to detect of 1440 s and no alerts on the three benign cases.
Trade-off: a longer window holds more state and can merge unrelated failures behind a shared NAT address.

## Expected versus actual
| Case | Expected rules | Fired (v2) | v1 | v2 |
|---|---|---|---|---|
| C00 | Normal working day | none | none | PASS | PASS |
| C01 | Typo then success | none | none | PASS | PASS |
| C02 | Travel to Ireland | none | none | PASS | PASS |
| C03 | Brute force, then login | 100102, 100104 | 100102, 100104, 100105 | PASS | PASS |
| C04 | Fast password spray | 100103 | 100103 | PASS | PASS |
| C05 | Low-and-slow spray | 100103 | 100103 | FAIL | PASS |
| C06 | Sign-in from new country | 100105 | 100105 | PASS | PASS |
| C07 | MFA fatigue | 100106, 100107 | 100106, 100107 | PASS | PASS |

Result: v1 passed 7 of 8 cases, v2 passed 8 of 8.
False positives: 0. Mean time to detect (v2): 360 s.

## Lessons
- Test each rule against a deliberately evasive version of its own attack.
- Keep a benign control for every detection (cases C01 and C02).
- Next: add an allow-list for known shared egress addresses before widening any window further.
