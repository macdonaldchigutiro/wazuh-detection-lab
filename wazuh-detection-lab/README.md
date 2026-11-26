# Wazuh detection lab and incident response case study

Test a detection, investigate an alert, write up the findings. One repo, reproducible end to end.

## Frameworks, in the order they are used
| Order | Framework | How this repo uses it |
|---|---|---|
| 1 | **NIST CSF 2.0** (Detect, Respond) | Sets the goal: detect credential attacks (DE.CM, DE.AE) and respond (RS.AN, RS.MI). |
| 2 | **MITRE ATT&CK** | Every rule and test case is tagged: T1110.001, T1110.003, T1078, T1621. |
| 3 | **Wazuh pipeline** | Collect (localfile, JSON) -> decode (JSON decoder) -> match (rules 100100-100108, CDB list) -> alert. |
| 4 | **Detection test method** | Each case states expected rules and rules that must not fire; the harness records actual results. |
| 5 | **NIST SP 800-61r2** | Preparation (lab/), Detection and Analysis (dashboard), Containment/Eradication/Recovery and Post-incident (docs/incident-report.md). |

## Layout
```
lab/rules/signin_rules.xml     Wazuh rules 100100-100108 (v2 tuned)
lab/lists/allowed_countries    CDB baseline (GB, IE)
lab/ossec-snippets.xml         localfile and list config
tools/lab.py                   generate logs, emulate rules, score, write report, build dashboard
data/logs/signin.json          synthetic sign-in logs (NDJSON, ECS-style fields)
data/ground_truth.json         event id -> test case
data/results.json              expected vs actual for ruleset v1 and v2
docs/incident-report.md        short incident report, filled from real results
dashboard/                     template.html and the built index.html
```

## Run
```
python tools/lab.py        # Python 3.9+, no dependencies; open dashboard/index.html
```

## Test cases
| Case | Attack or control | Expected |
|---|---|---|
| C00 | Normal day (control) | no alerts |
| C01 | Typo then success (control) | no 100102-100104 |
| C02 | Travel to Ireland (control) | no 100105 |
| C03 | Brute force then login | 100102, 100104 |
| C04 | Fast password spray | 100103 |
| C05 | Low-and-slow spray | 100103 |
| C06 | New-country sign-in | 100105 |
| C07 | MFA fatigue | 100106, 100107 |

Result: ruleset v1 passes 7 of 8 (misses C05); v2 widens rule 100103 to 1800 s and passes 8 of 8 with no false positives.

## Run it against a real Wazuh manager
1. Copy `lab/rules/signin_rules.xml` to `/var/ossec/etc/rules/` and `lab/lists/allowed_countries` to `/var/ossec/etc/lists/`.
2. Add `lab/ossec-snippets.xml` to `ossec.conf`, place the log at `/var/log/signin-lab/signin.json`, restart the manager.
3. Check a line with `/var/ossec/bin/wazuh-logtest`, or replay the file and read `/var/ossec/logs/alerts/alerts.json`.

## Caveats
- The "actual" results come from `tools/lab.py`, a Python emulator that mirrors the rules. It was not run on a live manager.
- Chained rules (100104, 100107) use `frequency` with `if_matched_sid`; confirm the counts with wazuh-logtest, as they can need adjusting.
- All users, addresses (RFC 5737 ranges) and events are synthetic.
