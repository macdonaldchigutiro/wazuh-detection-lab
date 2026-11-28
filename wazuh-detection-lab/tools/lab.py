#!/usr/bin/env python3
"""Wazuh detection lab harness.

  generate -> synthetic sign-in logs (NDJSON) + ground truth (seeded, reproducible)
  detect   -> a rule emulator that mirrors lab/rules/signin_rules.xml, run for v1 and v2
  score    -> expected vs actual per test case, plus headline metrics
  report   -> docs/incident-report.md filled from the real results
  build    -> dashboard/index.html with the results embedded

Run:  python tools/lab.py
The emulator stands in for a live manager. Confirm each rule with wazuh-logtest (see README).
"""
import datetime as dt
import json
import pathlib
import random
from collections import defaultdict, deque

ROOT = pathlib.Path(__file__).resolve().parent.parent
T0 = dt.datetime(2026, 11, 24, 8, 0, tzinfo=dt.timezone.utc)   # lab day starts 08:00 UTC
ALLOWED = {"GB", "IE"}                                         # mirrors lab/lists/allowed_countries
USERS = ["a.bello", "j.okafor", "m.chikwanha", "s.patel", "t.nkosi", "r.dube",
         "l.moyo", "c.evans", "p.ncube", "d.smith", "k.banda", "h.ali"]
UAS = ["Chrome", "Safari", "Edge", "Firefox"]
RULESETS = {"v1": {"label": "v1 baseline", "spray_window": 300},
            "v2": {"label": "v2 tuned", "spray_window": 1800}}
NO_ALERTS = [100102, 100103, 100104, 100105, 100106, 100107]

CASES = [
    dict(id="C00", name="Normal working day", malicious=False, tactic="Baseline", tech=[],
         desc="Routine successful sign-ins from known networks. Nothing should alert.",
         expected=[], must_not=NO_ALERTS),
    dict(id="C01", name="Typo then success", malicious=False, tactic="Baseline", tech=[],
         desc="Three failed attempts then success. Below the brute-force threshold of six.",
         expected=[], must_not=[100102, 100103, 100104]),
    dict(id="C02", name="Travel to Ireland", malicious=False, tactic="Baseline", tech=[],
         desc="A legitimate sign-in from Dublin. Ireland is in the allowed-country list.",
         expected=[], must_not=[100105]),
    dict(id="C03", name="Brute force, then login", malicious=True, tactic="Credential Access",
         tech=["T1110.001", "T1078"],
         desc="Twelve guesses against one account in 88 s from one address, then a success.",
         expected=[100102, 100104], must_not=[]),
    dict(id="C04", name="Fast password spray", malicious=True, tactic="Credential Access",
         tech=["T1110.003"],
         desc="One attempt each against eight accounts in under four minutes.",
         expected=[100103], must_not=[]),
    dict(id="C05", name="Low-and-slow spray", malicious=True, tactic="Credential Access",
         tech=["T1110.003"],
         desc="One attempt every six minutes against seven accounts, built to stay under a short window.",
         expected=[100103], must_not=[]),
    dict(id="C06", name="Sign-in from new country", malicious=True, tactic="Initial Access",
         tech=["T1078"],
         desc="A valid password used from Lagos, which is outside the account's baseline.",
         expected=[100105], must_not=[]),
    dict(id="C07", name="MFA fatigue", malicious=True, tactic="Credential Access",
         tech=["T1621"],
         desc="Seven denied push prompts in six minutes, then the user approves one.",
         expected=[100106, 100107], must_not=[]),
]
RULE_NAMES = {100101: "Failed sign-in", 100102: "Brute force", 100103: "Password spray",
              100104: "Success after brute force", 100105: "New-country sign-in",
              100106: "MFA push flood", 100107: "MFA approved after flood"}


def generate(seed=7):
    rnd = random.Random(seed)
    events, truth, n = [], {}, [0]

    def add(t, case, user, ip, outcome, action="signin", cc="GB", city="London", ua="Chrome"):
        n[0] += 1
        eid = f"E{n[0]:05d}"
        ts = (T0 + dt.timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%SZ")
        events.append({"@timestamp": ts,
                       "event": {"id": eid, "dataset": "lab.signin", "action": action, "outcome": outcome},
                       "user": {"name": user},
                       "source": {"ip": ip, "geo": {"country_iso_code": cc, "city": city}},
                       "user_agent": {"name": ua}})
        truth[eid] = case

    home = {u: f"192.0.2.{10 + i}" for i, u in enumerate(USERS)}
    for u in USERS:                                       # C00 baseline traffic
        for _ in range(rnd.randint(3, 5)):
            add(rnd.randint(60, 28000), "C00", u, home[u], "success", ua=rnd.choice(UAS))
    for u in ["d.smith", "c.evans", "l.moyo"]:            # C01 typos
        t = rnd.randint(1000, 26000)
        for i in range(3):
            add(t + i * 6, "C01", u, home[u], "failure")
        add(t + 22, "C01", u, home[u], "success")
    add(5 * 3600 + 120, "C02", "s.patel", "192.0.2.200", "success", cc="IE", city="Dublin")

    b = 2 * 3600                                          # C03 brute force
    for i in range(12):
        add(b + i * 8, "C03", "j.okafor", "203.0.113.50", "failure", cc="RU", city="Moscow", ua="python-requests")
    add(b + 100, "C03", "j.okafor", "203.0.113.50", "success", cc="RU", city="Moscow", ua="python-requests")

    for i, u in enumerate(USERS[:8]):                     # C04 fast spray
        add(4 * 3600 + i * 30, "C04", u, "198.51.100.23", "failure", cc="NL", city="Amsterdam", ua="curl")
    for i, u in enumerate(USERS[4:11]):                   # C05 slow spray
        add(5 * 3600 + i * 360, "C05", u, "198.51.100.77", "failure", cc="NL", city="Amsterdam", ua="curl")

    add(6 * 3600, "C06", "a.bello", "203.0.113.99", "success", cc="NG", city="Lagos")

    m = 6 * 3600 + 1800                                   # C07 MFA fatigue
    for i in range(7):
        add(m + i * 50, "C07", "m.chikwanha", "203.0.113.77", "denied", "mfa_push", "RO", "Bucharest")
    add(m + 7 * 50 + 20, "C07", "m.chikwanha", "203.0.113.77", "approved", "mfa_push", "RO", "Bucharest")

    events.sort(key=lambda e: e["@timestamp"])
    return events, truth


def parse(ts):
    return dt.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc).timestamp()


def detect(events, spray_window):
    """Mirror of lab/rules/signin_rules.xml. Returns a list of alerts."""
    alerts, last = [], {}
    fails, spray, pushes, chain = defaultdict(deque), defaultdict(deque), defaultdict(deque), {}
    base = T0.timestamp()

    def fire(rid, level, desc, mitre, e, t, key, ignore=0):
        if t - last.get((rid, key), -1e12) < ignore:
            return False
        last[(rid, key)] = t
        alerts.append({"rule": rid, "level": level, "desc": desc, "mitre": mitre,
                       "event_id": e["event"]["id"], "t": round(t - base),
                       "user": e["user"]["name"], "ip": e["source"]["ip"]})
        return True

    for e in events:                                      # already time-sorted
        t = parse(e["@timestamp"])
        u, ip = e["user"]["name"], e["source"]["ip"]
        act, out = e["event"]["action"], e["event"]["outcome"]
        cc = e["source"]["geo"]["country_iso_code"]

        if act == "signin" and out == "failure":
            fire(100101, 3, f"Sign-in failed for {u} from {ip}", [], e, t, ("f", u, ip, t))
            q = fails[(ip, u)]
            q.append(t)
            while t - q[0] > 120:
                q.popleft()
            if len(q) >= 6 and fire(100102, 10, f"Brute force: repeated failures for {u} from {ip}",
                                    ["T1110.001"], e, t, (ip, u), 120):
                chain[("b", ip, u)] = t
            s = spray[ip]
            s.append((t, u))
            while t - s[0][0] > spray_window:
                s.popleft()
            if len({x[1] for x in s}) >= 5:
                fire(100103, 10, f"Password spray: failures across many users from {ip}",
                     ["T1110.003"], e, t, ip, spray_window)

        elif act == "signin" and out == "success":
            if t - chain.get(("b", ip, u), -1e12) <= 300:
                fire(100104, 12, f"Successful sign-in for {u} after brute force from {ip}",
                     ["T1110.001", "T1078"], e, t, (ip, u))
            if cc not in ALLOWED:
                fire(100105, 8, f"Successful sign-in for {u} from non-baseline country {cc}",
                     ["T1078"], e, t, (ip, u, t))

        elif act == "mfa_push" and out == "denied":
            q = pushes[u]
            q.append(t)
            while t - q[0] > 600:
                q.popleft()
            if len(q) >= 5 and fire(100106, 10, f"MFA fatigue: push flood against {u}",
                                    ["T1621"], e, t, u, 600):
                chain[("m", u)] = t

        elif act == "mfa_push" and out == "approved":
            if t - chain.get(("m", u), -1e12) <= 600:
                fire(100107, 13, f"MFA approved after push flood for {u}", ["T1621", "T1078"], e, t, u)
    return alerts


def score(events, truth, alerts):
    base = T0.timestamp()
    times = defaultdict(list)
    for e in events:
        times[truth[e["event"]["id"]]].append(round(parse(e["@timestamp"]) - base))
    rows = []
    for c in CASES:
        ts = sorted(times[c["id"]])
        al = [a for a in alerts if truth[a["event_id"]] == c["id"] and a["level"] >= 7]
        fired = sorted({a["rule"] for a in al})
        missing = [r for r in c["expected"] if r not in fired]
        violations = [r for r in fired if r in c["must_not"]]
        hits = [a["t"] for a in al if a["rule"] in c["expected"]]
        rows.append({**c, "fired": fired, "missing": missing, "violations": violations,
                     "pass": not missing and not violations,
                     "ttd": (min(hits) - ts[0]) if hits else None, "events": ts, "alerts": al})
    mal = [r for r in rows if r["malicious"]]
    detected = [r for r in mal if not r["missing"]]
    ttds = [r["ttd"] for r in detected if r["ttd"] is not None]
    metrics = {"passed": sum(r["pass"] for r in rows), "total": len(rows),
               "detected": len(detected), "malicious": len(mal),
               "false_positives": sum(len(r["alerts"]) for r in rows if not r["malicious"]),
               "mttd": round(sum(ttds) / len(ttds)) if ttds else None}
    return {"cases": rows, "metrics": metrics}


def clock(t):
    s = 8 * 3600 + t
    return f"{s // 3600:02d}:{s % 3600 // 60:02d}:{s % 60:02d}"


def story(res):
    c3 = next(c for c in res["cases"] if c["id"] == "C03")
    ev = c3["events"]
    steps = [(ev[0], "First failed sign-in for j.okafor from 203.0.113.50 (Moscow, python-requests)", "in")]
    for a in c3["alerts"]:
        steps.append((a["t"], f"Rule {a['rule']} (level {a['level']}): {a['desc']}",
                      "hi" if a["level"] >= 12 else "wa"))
    steps.append((ev[-1], "Final event of the case: the successful sign-in that completed the compromise", "in"))
    return sorted(steps)


def write_report(results):
    v1, v2 = results["v1"], results["v2"]
    pick = lambda r, i: next(x for x in r["cases"] if x["id"] == i)
    c3, c5b = pick(v2, "C03"), pick(v2, "C05")
    rows = "\n".join(
        f"| {x['id']} | {x['name']} | {', '.join(map(str, x['expected'])) or 'none'} | "
        f"{', '.join(map(str, a['fired'])) or 'none'} | {'PASS' if x['pass'] else 'FAIL'} | "
        f"{'PASS' if a['pass'] else 'FAIL'} |"
        for x, a in zip(v1["cases"], v2["cases"]))
    steps = "\n".join(f"| {clock(t)} | {txt} |" for t, txt, _ in story(v2))
    md = f"""# Incident report: brute force against j.okafor

**Status:** contained in the lab. **Severity:** High. **Date:** 24 Nov 2026 (synthetic data, UTC).

## Summary
At {clock(c3['events'][0])} a single address (203.0.113.50) began guessing the password for j.okafor. Rule 100102 raised
a level 10 alert {c3['ttd']} s after the first failure. At {clock(c3['events'][-1])} the guesses succeeded and rule 100104
raised a level 12 alert. A new-country alert (100105) fired on the same sign-in because Russia is outside the baseline.
Treat the account as compromised.

## Timeline
| Time (UTC) | Event |
|---|---|
{steps}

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
a time to detect of {c5b['ttd']} s and no alerts on the three benign cases.
Trade-off: a longer window holds more state and can merge unrelated failures behind a shared NAT address.

## Expected versus actual
| Case | Expected rules | Fired (v2) | v1 | v2 |
|---|---|---|---|---|
{rows}

Result: v1 passed {v1['metrics']['passed']} of {v1['metrics']['total']} cases, v2 passed {v2['metrics']['passed']} of {v2['metrics']['total']}.
False positives: {v2['metrics']['false_positives']}. Mean time to detect (v2): {v2['metrics']['mttd']} s.

## Lessons
- Test each rule against a deliberately evasive version of its own attack.
- Keep a benign control for every detection (cases C01 and C02).
- Next: add an allow-list for known shared egress addresses before widening any window further.
"""
    (ROOT / "docs" / "incident-report.md").write_text(md)


def main():
    events, truth = generate()
    (ROOT / "data" / "logs" / "signin.json").write_text("\n".join(json.dumps(e) for e in events) + "\n")
    (ROOT / "data" / "ground_truth.json").write_text(json.dumps(truth, indent=1))
    results = {}
    for k, v in RULESETS.items():
        results[k] = score(events, truth, detect(events, v["spray_window"]))
        results[k].update(label=v["label"], spray_window=v["spray_window"])
    payload = {"versions": results, "story": [[clock(t), txt, lv] for t, txt, lv in story(results["v2"])],
               "rules": RULE_NAMES, "total_events": len(events),
               "event_records": [{"case": truth[e["event"]["id"]], **e} for e in events]}
    (ROOT / "data" / "results.json").write_text(json.dumps(payload, indent=1))
    write_report(results)
    tpl = ROOT / "dashboard" / "template.html"
    if tpl.exists():
        (ROOT / "dashboard" / "index.html").write_text(tpl.read_text(encoding="utf-8").replace("/*__DATA__*/null", json.dumps(payload)), encoding="utf-8")
    for k, r in results.items():
        print(k, r["metrics"], "failing:", [c["id"] for c in r["cases"] if not c["pass"]])
    print(len(events), "events written")


if __name__ == "__main__":
    main()
