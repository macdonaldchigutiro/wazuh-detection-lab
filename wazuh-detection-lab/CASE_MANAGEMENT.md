# Local SQLite SOC case management

This is an **offline development feature**. It is **not** a live Wazuh server. No cloud VM, Docker or additional Python packages are needed.

## Windows PowerShell setup

From the repository root (outer directory):

~~~powershell
cd "C:\Users\Macdee\Desktop\wazuh-detection-lab"
git status
git pull --ff-only origin main
cd ".\wazuh-detection-lab"
python -X utf8 tools/lab.py
python -m unittest discover -s tests -v
python -X utf8 tools/case_server.py
~~~

Open http://127.0.0.1:8765/ in a browser. Keep the server terminal open; Ctrl+C stops it.

If git pull refuses because of local modifications, **do not reset or discard changes**. Commit or safely stash them after reviewing git status, then pull.

## Features

- Seeds attack scenarios from existing data/results.json v2 results.
- Stores cases, assignee, severity, status and append-only activity history in data/incidents.sqlite3.
- Status options: Open, Investigating, Resolved.
- Adds timestamped notes to each incident's activity history.
- Refreshing or restarting the local server preserves saved changes.
- Benign control cases are not seeded as incidents.
- Database and SQLite WAL files are ignored by Git.

## API (local development only)

- GET /api/health
- GET /api/cases
- GET /api/cases/<id>
- PATCH /api/cases/<id> with JSON fields status, severity, and/or assignee
- POST /api/cases/<id>/notes with JSON field note
- GET / renders the separate case-management interface.

This local API is bound to 127.0.0.1 and has **no authentication or CSRF protection**. Do not publish it, forward its port, or expose it to your LAN/internet.

The page lives at dashboard/case_manager.html, separate from the existing generated dashboard/index.html; the detection engine and dashboard are unchanged. Integration and live Wazuh connectivity are future phases.

## Unified dashboard (new)

After pulling GitHub changes and running the lab generator, start the same local case server:

~~~powershell
cd "C:\Users\Macdee\Desktop\wazuh-detection-lab\wazuh-detection-lab"
python -X utf8 tools/lab.py
python -X utf8 tools/case_server.py
~~~

Open **http://127.0.0.1:8765/dashboard** for the main Wazuh SOC dashboard plus its integrated SQLite incident panel. The **Incidents** sidebar item takes you to that panel. Select any malicious detection case (C03-C07), update status or assignee, and add notes to the same SQLite database used by the standalone case manager at **http://127.0.0.1:8765/**.

The saved database is preserved when the page is regenerated. The file-based preview dashboard/index.html remains simulation-only and cannot reach the same-origin API.

## Phase 3: Activity History & Audit Centre

Open the unified local dashboard at http://127.0.0.1:8765/dashboard and select **Activity History** from the left navigation.

- Searches activity across all SQLite incidents (including notes and case updates).
- Filters by incident ID, **current assigned analyst**, action, date range and sort order.
- Exports the **currently filtered results** to a UTF-8 CSV file using the local API.
- Each row has an **Open case** shortcut to the associated saved incident.
- Incident saves and new notes refresh the centre automatically.

Backend endpoints:
- GET /api/activity
- GET /api/activity.csv

Both accept optional query parameters: search, case, assignee, actor, action, from, to, sort. Date values must use YYYY-MM-DD; sort is newest or oldest. CSV fields include UTC timestamp, incident ID, action, actor, current assignee, detail and case title. Dynamic SQL values are parameterised and exported values are escaped to reduce spreadsheet formula-injection risks.

**Data integrity:** These endpoints only read existing activity rows; there is no schema migration or deletion of your existing incidents.sqlite3. The action history already saved in your local SQLite database remains intact.

**Audit limitations:** Existing records store the generic actor **Local analyst**. The assigned analyst on a case is not reliably the person who changed the case. This is an educational local audit view, **not an authenticated or tamper-proof audit trail**. Real per-user attribution will need login identities and a secured backend in a future phase.

Run regression tests with:

~~~powershell
python -m unittest discover -s tests -v
~~~

## Reliable Windows launcher — use this instead of starting the Python server manually

From the outer repository directory:

~~~powershell
cd "C:\Users\Macdee\Desktop\wazuh-detection-lab"
.\start-soc.ps1
~~~

If PowerShell blocks this local script due to execution policy, run the launcher only for that invocation:

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\start-soc.ps1"
~~~

The launcher:
1. Finds the process listening on local port 8765.
2. **Stops it only if it is a Python case_server.py process**; refuses to terminate unrelated software.
3. Checks that the local code contains both the dashboard and activity API routes.
4. Regenerates the dashboard from the existing simulation.
5. Starts the server using the absolute Python script path.
6. Confirms both **/api/activity** and **/dashboard** respond correctly before opening the browser.

To stop the local server without deleting the database:

~~~powershell
.\start-soc.ps1 -Stop
~~~

This replaces the previous repeated manual PID lookup, Stop-Process, generator, start-server and browser-test workflow. It is local development tooling only; do not expose the unauthenticated server publicly.

## Phase 4: Print-ready incident reports (PDF via browser)

From the unified dashboard, open **Case Management** for a malicious simulated case and select **Print / Save PDF report**. The new report window combines the latest SQLite case fields, v2 simulation detections, MITRE mappings and recorded investigation notes. Choose **Print / Save as PDF**, and in the browser print dialog choose **Save as PDF** / **Microsoft Print to PDF**.

The report route is **GET /reports/<incident_id>** (for example, `/reports/INC-0C03`). It is available only through the local case server, not through the static dashboard file. No additional PDF dependencies are required.

These reports are **simulation evidence, not actual live-Wazuh incidents**. The printable view reads the existing database and does not mutate or erase cases. The report is generated on demand, so it reflects saved updates at the time it is opened. CSV export remains available separately in Activity History.

Activity History now formats timestamps for people (UTC) and collapses long notes with **Read more**.

## Phase 5 — Controlled incident response lifecycle

The local SOC dashboard and standalone case manager share the same SQLite-backed state. The new workflow is:

**New → Triaged → Investigating → Contained → Resolved → Closed**

- Existing **Open** incidents are deliberately preserved as **Open** and can advance to **Triaged**. Existing **Investigating** and **Resolved** incidents are also preserved.
- An incident can only advance to an allowed next state; a Resolved or Closed incident may be reopened to Investigating with a mandatory reopen reason.
- **Resolved** requires a saved resolution note. **Closed** requires resolution notes and a closure reason. Closed cases are read-only until explicitly reopened.
- Priorities are **P1 (critical), P2 (high), P3 (medium), P4 (low)**, separate from detection severity.
- Any successful edit generates an action in the existing append-only activity history; the Activity History and PDF report reflect these values.
- New fields are added to the existing `incidents` SQLite table **in place** using `ALTER TABLE`; no records or activity notes are deleted. Priority is inferred from severity only when the column is first added, so subsequent analyst changes are retained.
- The workflow runs in **local simulation mode only**, without authentication or proof of analyst identity. It does not claim that simulated containment actions were executed.

### Applying the update safely on Windows

From the **outer** project root, check local changes and update with `git pull --ff-only origin main`; do not reset if there are conflicts. Then run the existing launcher:

~~~powershell
powershell -NoProfile -ExecutionPolicy Bypass -File ".\start-soc.ps1"
~~~

The server performs the additive SQLite schema migration on startup. Tests can be run independently from the inner project folder:

~~~powershell
python -m unittest discover -s tests -v
~~~

To test, open **Case Management → INC-0C03**. For an existing Open incident, advance to Triaged, then Investigating, then Contained; try resolving without a resolution note (should be rejected), then supply the note. Try closing without a closure reason (should be rejected), then save the reason to close. The audit centre should show each transition. Use a test incident for this sequence if you do not want to close an existing investigation.

## Phase 5.1 — Closure/reopen reason persistence repair

Earlier versions intentionally cleared the current closure reason when a Closed incident was reopened, and stored reopening reasons only as audit text. Both behaviours made the reasons appear missing on refresh.

The server now adds a **reopen_reason** field to the existing SQLite incidents table without dropping records, keeps the last recorded closure reason when reopening, and writes the latest reopening reason into both the incident record and Activity History. The dashboard displays **Previous reopen reason** separately from the blank **New reopen reason** field, so every future reopening still requires a fresh justification.

On server startup, the migration tries to recover formerly cleared closure and reopen reasons from the stored **Closed** and **Reopened** activity entries if the respective incident fields are empty. Recovery is best-effort and only possible when the old activity entry contains the reason. The audit history remains the chronological source of every prior reason; the incident fields display the most recent reason.

If a previously closed case is reopened, its last closure reason is a **historical record** and should be updated when a later closure is performed. Do not present a previous closure as evidence that a new investigation has been completed.

Tests: `python -m unittest discover -s tests -v` from the inner `wazuh-detection-lab` directory.

## Phase 6 — Incident Evidence Management (local simulation)

Open **SOC dashboard → Detections → select C03/C04 → Case Management → Evidence Management**.

1. Select **Log**, **JSON**, **Text** or **File**.
2. Enter a filename-like **Evidence name** (for example `failed-signins.log`), optional IPv4/IPv6 source IP, event ID, timestamp (ISO 8601 with timezone), and short description.
3. **Paste evidence contents** into the text box, **or attach a local file** using the file picker. If a file is selected, the file bytes are used instead of pasted text. Max **256 KiB per record**.
4. Choose **Register evidence**. Successful registration writes the original bytes into the existing local `incidents.sqlite3` file and records their SHA-256 fingerprint, exact byte count, registration time and incident association. Activity History receives an **Evidence added** entry.
5. Under the saved evidence entry, choose **Verify SHA-256** to recompute the fingerprint from currently stored bytes and compare it with the original registration digest; **Download bytes** retrieves the stored artifact (`.bin` downloaded filename, byte-for-byte contents).
6. Open **Print / Save PDF report** to see evidence references and hashes in the incident report.

API endpoints (all localhost on port 8765):

- `POST /api/cases/{incident_id}/evidence`: JSON with `kind`, `filename`, optional `source_ip`, `event_id`, `captured_at`, `description`, and exactly one of `content` (UTF-8) or `content_base64` (file bytes).
- `GET /api/cases/{incident_id}/evidence`: evidence metadata (no raw payload).
- `GET /api/cases/{incident_id}/evidence/{id}/verify`: compare current bytes, size and saved SHA-256.
- `GET /api/cases/{incident_id}/evidence/{id}/download`: retrieve the exact registered bytes as a binary download.

**Data preservation and limitations:** Phase 6 creates an additional `evidence` SQLite table. It does not delete, rewrite or replace existing incident/activity records. The API deliberately has no evidence-edit or evidence-delete route. Closed incidents cannot accept new evidence until reopened. This is a bounded **local simulated evidence register**, not a secure evidence vault or verified forensic chain of custody. Someone with unrestricted filesystem/database access could change both stored evidence and its hash. No authentication, encrypted storage, live Wazuh ingestion or external timestamp authority is provided; never expose the server publicly or upload sensitive real-world records. Use anonymised test events.

### Phase 6 manual exercise

On a non-Closed simulated incident (for example `INC-0C03`):

- Kind: **JSON**
- Evidence name: **signin-e42.json**
- Source IP: **192.0.2.42** (documentation-only address)
- Event ID: **E-42**
- Description: **Simulated failed authentication**
- Content: `{"event_id":"E-42","action":"failed_login","source_ip":"192.0.2.42"}`

Click Register evidence, then Verify SHA-256. Expect **VERIFIED**. Download the bytes and open the PDF report to check that this evidence ID and SHA-256 appear. Activity History should include **Evidence added**. Reload the browser: the evidence entry must remain present.

### Automated tests

From inner project directory:

~~~powershell
python -m unittest discover -s tests -v
~~~

Regression tests include evidence registration, persistence across database init, byte-exact download, digest mismatch after simulated corruption in a temporary test database, input validation and refusal to append evidence to Closed cases.

## Phase 7 — Investigation and threat context (offline simulation)

Use the **SOC dashboard → Detections → C03 → Case Management → Investigation & Threat Context** panel.

**Capabilities:** inspect chronological authentication and MFA events from the 95-record `data/results.json` test dataset; list source IPs, counts, users and cross-case event matches; filter by one source IPv4/IPv6; inspect lab alert rule IDs and MITRE ATT&CK technique descriptions; record an analyst verdict and 10–4000-character findings narrative linked to IDs of evidence previously registered for the same incident.

**API:**
- `GET /api/cases/INC-0C03/investigation` — case-specific timeline, simulated detection alerts, matching source IPs and technique mapping
- `GET /api/cases/INC-0C03/investigation?ip=203.0.113.50` — related events using exact IP matching across *all* simulated cases, with case IDs explicitly shown
- `GET /api/cases/INC-0C03/findings` — saved analyst findings
- `POST /api/cases/INC-0C03/findings` — JSON body such as:
  `{"verdict":"Confirmed malicious","analyst":"Lab analyst","narrative":"Repeated synthetic sign-in failures followed by a successful sign-in from the same source.","evidence_refs":[1]}` (use only evidence IDs that exist for the specific case).

**Constraints:** all results are offline simulator data. The ground-truth `malicious` label is from the training scenario, **not** an independent verdict. IP matching is deterministic, not an attribution claim. No external IP reputation, WHOIS, geolocation service, live Wazuh collector, threat feed, or external intelligence is consulted. Addresses from RFC 5737 documentation networks are examples only. Mappings are authored descriptions aligned to the scenario/rules; they are not a substitute for a full ATT&CK evaluation. Activity History and incident reports include saved analyst findings. Existing cases, evidence and notes are preserved; no destructive database migration occurs. Findings are append-only through the application and blocked for Closed incidents.

**Manual check:** Select C03 and verify the event timeline shows failed sign-ins from `203.0.113.50` followed by a successful sign-in. Select the IP card or type it into the filter, then **Investigate IP**; confirm the correlation counters and events. Review `T1110.001` and `T1078` technique descriptions. Record an **Inconclusive** or **Confirmed malicious** assessment with a narrative and optionally reference existing C03 evidence #1. Refresh the page and confirm the finding persists. Then open the incident PDF and verify that the finding appears.

Run regression tests on Windows or Ubuntu from the inner project folder:
`python -X utf8 -m unittest discover -s tests -v`.

## Phase 8A — Offline Wazuh JSON/NDJSON alert ingestion (no manager required)

This stage intentionally supports **offline imports only**. It is ready to accept a future export of Wazuh manager `/var/ossec/logs/alerts/alerts.json`, where Wazuh stores alerts that meet its configured threshold, but it does **not** connect to a running manager, access a remote endpoint, or assert that a file is genuine Wazuh output.

### How to use

1. Pull the latest code and run the existing `start-soc.ps1` launcher.
2. Open `http://127.0.0.1:8765/dashboard` → **Detections → C03 → Case Management**.
3. Scroll to **Wazuh Alert Import — Phase 8**. Click **Load 3 demo alerts**. The imported-alert list should show 3 clearly-labelled **DEMO sample** records. Repeat the button: it must report **0 imported, 3 duplicates skipped**.
4. Alternatively, choose a UTF-8 `.json`, `.jsonl`, `.ndjson` or `.txt` file in the upload control, then click **Import selected file**. Accepts one JSON object, an array of alert objects, or newline-delimited JSON alerts (one per line).
5. Review the alert table and filter by source IP; refresh or restart to verify saved data remains in SQLite.

**Sample alert structure** (illustrative only; not captured from a real manager):

~~~json
{"timestamp":"2026-12-01T10:05:00Z","id":"demo-0001","rule":{"id":"5710","level":8,"description":"Simulated SSH authentication failure","mitre":{"id":["T1110"]}},"agent":{"id":"001","name":"demo-linux"},"manager":{"name":"demo-manager"},"data":{"srcip":"192.0.2.80","srcuser":"demo-admin"},"location":"/var/log/auth.log"}
~~~

**Supported Wazuh-style fields:** `timestamp` (or `@timestamp`), `id`, `rule.id`, `rule.level`, `rule.description`, `rule.mitre.id`, `agent.id`, `agent.name`, `manager.name`, `data.srcip`, `data.srcuser` / `data.dstuser`, `location`. The original JSON structure is retained separately in the `imported_alerts.raw_json` database column for future processing (but is not directly displayed or downloaded through the API).

**Safety and constraints:** maximum file size 1 MiB, maximum 250 alert objects per upload and 32 KiB per record. Each batch is validated **before** insertion; malformed records produce an error instead of partial import. Duplicate detection is by SHA-256 of canonicalised original JSON (identical records in subsequent imports are skipped). The table is read-only through this application, with a 100-row display limit, UTC date formatting, separate origins for **DEMO sample** and **File import · unverified**. Imported alerts do **not** automatically open incidents, change existing case statuses, perform active responses or merge with the 95 simulated events.

**API endpoints** (local-only, no authentication, never expose publicly):
- `GET /api/alerts/sample` — built-in synthetic three-alert demo JSON.
- `POST /api/alerts/import` — JSON body `{"content":"<JSON, array, or NDJSON>","origin":"file-import"}` or `"origin":"sample"`, returns `received`, `imported`, `duplicates`.
- `GET /api/alerts/imported` — newest 100 alert metadata records and total count.
- `GET /api/alerts/imported?ip=192.0.2.80` — matching source-IP alert metadata.

**Before adding a second laptop:** do not configure Wazuh API credentials or change network/firewall settings yet. Once a Wazuh manager has been installed, the next phase is a separately authenticated local-network transport, read-only ingestion, checkpoints, provenance and network security controls.

Run all regression tests from the inner project folder:
`python -X utf8 -m unittest discover -s tests -v`.

## Phase 8B — Imported alert investigation, controlled incident linking and CSV/report output

The local dashboard's **Wazuh Alert Import** section now displays alert descriptions as clickable links. Click one to open its metadata and collapsible **full imported JSON**. These are still *unverified file imports or synthetic sample records*, never authenticated live Wazuh data. A stored raw alert is read-only through the UI.

### Manually link an imported alert to an incident

1. Open the dashboard on localhost, choose **Detections → C03 → Case Management**, scroll to **Wazuh Alert Import**.
2. Click an imported alert description to open details.
3. Choose an existing incident from the dropdown, e.g. **INC-0C03**. Provide an analyst name and a **10–1500 character justification** explaining the relationship.
4. Click **Link alert to incident**. The action is stored in the new `imported_alert_links` table with the analyst, incident, import origin and justification; a corresponding **Imported alert linked** entry is appended to the incident Activity History. Existing incidents and alert records are not rewritten.
5. Scroll to **Linked imported alerts** for the incident to review the reference and reason. Open **Print / Save PDF report** for that incident to see the linked alert references and justifications.
6. Click **Export alerts CSV** at the top of the imported alert list (optionally after an IP filter). The export is limited to 1000 rows per request, has spreadsheet-formula escaping and excludes raw JSON. Local import detail and report data never establish source authenticity.

### Constraints

An analyst may link multiple alerts to an incident and an alert may be referenced by more than one incident. Attempting the same alert→incident pair twice is rejected. Linking to Closed incidents is blocked until an authorized reopen. There is no auto-created incident, automatic alert correlation, deletion or unlinked action in Phase 8B. Links are append-only via the local API, not forensic-grade chain of custody. The alert inspector displays JSON as escaped text (not executable markup). The app is unauthenticated and **must remain bound to 127.0.0.1**.

**New endpoints**:
- `GET /api/alerts/imported/{id}` — full normalized alert metadata plus original imported JSON and manually linked incidents
- `POST /api/alerts/imported/{id}/link` — body `{"incident_id":"INC-0C03","actor":"Lab analyst","justification":"The imported alert is relevant to this simulated case for demonstration."}`
- `GET /api/cases/{incident_id}/imported-alerts` — linked alert metadata, provenance and analyst reasons
- `GET /api/alerts/imported.csv` — CSV export, with optional `?ip=...` filter

### Manual regression

Use existing three **DEMO sample** alerts and two **File import · unverified** alerts. Open any demo alert, review metadata and JSON, link it to INC-0C03 with a substantive reason, check the **Linked imported alerts** section and the printable incident report. Repeat the link to confirm duplicate rejection. Import counts should remain **five**; linkage does not duplicate alerts. Restart to verify linked records persist.

Automated tests: `python -X utf8 -m unittest discover -s tests -v` from the inner `wazuh-detection-lab` folder.

## Phase 8C — Offline ingestion operations and future manager readiness

Phase 8C is safe to run **before** installing a Wazuh manager on a second laptop. The feature remains strictly offline, with `connection_enabled=false` and zero outbound requests.

### Dashboard

From **Detections → C03 → Case Management**, scroll to **Ingestion Monitoring (Phase 8C)**. Its four views are:

1. **Import history**: each *valid* JSON/NDJSON import attempt is recorded, including retries containing only duplicates. Displays the chosen file label or `demo:built-in`, UTC processing time, received/imported/duplicate totals and full SHA-256 hash of file contents. Historical uploads made *before* installing Phase 8C are preserved in `imported_alerts` but do not acquire a fabricated import-run record.
2. **Source checkpoints**: most recent run ID, file SHA-256, date/time and last locally stored alert-row ID for each source label. These checkpoints record **offline file submissions only**; they are not remote API cursors and do not imply live collection, file offsets or a verified trust boundary.
3. **Imported alert correlation**: groups current imported alerts by **exact source IP**, with counts, time range, rule IDs, accounts, agents and manually linked incident IDs. Supports an optional IP filter. Correlation is descriptive; shared IPs do not establish attack attribution, compromise or malicious intent. Demo and unverified file imports remain explicitly labelled.
4. **Manager readiness**: reads optional environment configuration in memory, reports whether private-address host, port and token are *present*, but deliberately never returns hostnames, token values or secrets and never connects to the manager.

### Offline test

- Select **Load 3 demo alerts**. Since the existing three demo alerts are already saved, the import should report **0 imported / 3 duplicates**.
- Inspect **Import history** for a new `demo:built-in` entry showing 3 received, 0 imported and 3 duplicates.
- Inspect **Source checkpoints** for a `demo:built-in` entry. Repeat the demo import and confirm another history row but still one latest checkpoint for that source.
- Inspect **Imported alert correlation**. Expect at least one group for `192.0.2.80` with 3 demo alerts. If existing two file-import records remain, expect a group for `198.51.100.45` with 2 alerts. Previously linked incident references, such as INC-0C03, appear in the matching IP group.
- Inspect **Manager readiness**. It should say **Offline-only: manager connection disabled**.
- Restart the application: records, checkpoint rows, saved links, incident notes and existing evidence should persist.

### Local-only API

- `GET /api/ingestion/history`: last 50 successful import attempts plus checkpoints and total count
- `GET /api/ingestion/correlation` or `?ip=192.0.2.80`: source-IP summaries from current imported alerts
- `GET /api/ingestion/manager-readiness`: offline-only readiness diagnostics without exposing credentials
- `POST /api/alerts/import` now optionally accepts `"source_name":"alerts.json"` alongside `content` and `origin`; the server treats it only as a label and never reads a filesystem path.

### Future manager setup (do not enable now)

When Wazuh manager is installed on a separate laptop, introduce a **separate authenticated read-only connector**. It should use validated TLS certificates, least-privilege credentials, no inbound exposure of this dashboard, bounded polling, idempotent remote event IDs, retry checkpoints and error monitoring. The configuration validator currently understands optional process environment variables `WAZUH_MANAGER_HOST` (literal private IPv4/IPv6), `WAZUH_MANAGER_PORT` (1–65535, default 55000) and `WAZUH_MANAGER_TOKEN` (presence check only). These do not activate any network requests. **Do not put a real manager token in source control or screenshots.** The manager and its exporter must remain inaccessible from the public internet; the current local HTTP dashboard has no authentication.

### Tests

Run from the inner app directory: `python -X utf8 -m unittest discover -s tests -v`.

New tests check idempotent imports and history, latest per-source checkpoint persistence, malformed-import refusal, offline source-IP correlation, manually linked incidents in correlation and disabled manager readiness. The 95-event synthetic simulation and imported alert tables remain distinct.

## Phase 9 — Offline Detection Engineering and Advisory Triage

**No Wazuh manager required.** This stage evaluates stored *unverified imported alerts* against three editable local rule templates. Findings are **read-only recommendations**: they do not change the priority, status, assigned analyst or evidence of any incident and do not trigger automated response actions. There is no external threat feed, arbitrary script execution, live Wazuh connection or remote security orchestration.

### Rules and configuration

- **DE-001 — Repeated authentication failures:** configurable minimum failure count within a rolling window, grouped by the same **origin + agent + username + source IP**. Defaults to 3 failures in 300 seconds.
- **DE-002 — Login success after failures:** configurable minimum preceding failures and a time window, with a later success for that same grouping. Defaults to 1 failure within 300 seconds before a success.
- **DE-003 — High-level Wazuh alert:** configured minimum alert level. Defaults to level 12 (not the lab's 0–16 Wazuh-style scoring rule).

Use **Detections → C03 → Case Management → Detection Engineering & Triage (Phase 9)**. For any rule, change **Enabled**, minimum events/window (where applicable), minimum rule level (where applicable), or **Suggested priority** and select **Save rule**. Changes persist in SQLite and immediately refresh findings and fixture metrics. Rules cannot run custom Python, SQL or system commands. The builtin rule types and severity descriptions are fixed; this is threshold-configurable local detection engineering, not a general rule scripting platform.

The panel explains each match, cites all supporting imported alert IDs, source IP, account, agent, import origin, timestamp and suggested severity/priority. Findings are computed from a bounded sample of imported alerts rather than copied into existing incident records. Normalization uses explicit outcome fields when present; otherwise it uses simple text heuristics. Names such as "successful login after failures" are classified as success before checking for failure keywords. Simulated and imported datasets are still separate.

### Labelled testing and false positives

A built-in labelled fixture contains **six curated synthetic cases**: benign isolated failure, benign normal login, benign routine high-level alert; suspicious repeated failures, suspicious success after failures, and suspicious high-level alert. It reports TP, FP, TN, FN, precision and recall as the detection settings change. **These are not real-world accuracy, production false-positive rates, SOC efficacy claims, or statistically meaningful risk estimates.** With default rules, one intentionally benign high-level alert is expected to trigger a false-positive (a useful triage demonstration). The fixture only verifies rule behaviour against authored scenarios; it does not replace unbiased validation or separate Wazuh integration tests.

### Endpoints and tests

- `GET /api/detection-engineering/overview` — enabled rules, explainable matches, priority suggestions and limits
- `GET /api/detection-engineering/rules` — stored rule templates and current configuration
- `PATCH /api/detection-engineering/rules/DE-001` — JSON body `{"minimum_events":2,"window_seconds":300,"suggested_priority":"P2","enabled":true}`
- `GET /api/detection-engineering/benchmark` — labelled six-scenario confusion matrix

**Manual smoke test:**
1. Open Phase 9 panel; with the existing three demo + two offline-file alerts, expect **5 imported alerts evaluated** and a **DE-002 success-after-failures finding** for `192.0.2.80` and `198.51.100.45` (provided the five example records are still present).
2. View a matching finding's imported alert IDs and P2 recommended priority. Verify the underlying case `INC-0C03` priority/status remains unchanged.
3. For **DE-001**, change **Minimum events** to **2** and click **Save rule**. Expect new DE-001 findings from both two-failure groups.
4. Refresh/restart and confirm minimum events=2 is saved. If you prefer default, restore it to **3**.
5. Check the labelled test results. Default rules produce 3 TP, 1 FP, 2 TN and 0 FN in the six curated cases; changing thresholds changes these values.
6. Run `python -X utf8 -m unittest discover -s tests -v` from the inner project directory for automated validation.

**Operational constraints:** Only local SQLite storage. The API is unauthenticated; keep `127.0.0.1:8765` strictly local. The real manager and network collector are *still not installed or connected*.

## Phase 10 — SOC analyst review queue and controlled escalation

**Offline-only:** works with the Phase 9 rule matches computed from local *unverified* imported alerts. It does not reach the actual Wazuh manager and cannot automate incident creation without an explicit analyst click.

The **SOC Analyst Investigation Queue (Phase 10)** panel is in **Detections → C03 → Case Management**, immediately above Phase 9. It shows review coverage, reviewed/pending counts, manual escalation totals, priority/status filters, current detection findings, analyst review history and detection rule tuning history.

### Human-reviewed decisions
1. Open a finding and inspect its supporting imported alert IDs and suggested priority.
2. Enter an **analyst name**, choose **True positive**, **False positive** or **Inconclusive**, and enter a meaningful reason (10–1500 characters).
3. Click **Save analyst review**. The latest verdict is preserved with a timestamp, plus a separate append-only history row for each subsequent decision. Changing a verdict adds an audit event instead of silently deleting its previous version.
4. Choose **Link to existing incident** or **Create a new incident** under **Manual escalation**. This is allowed **only after** the finding has been reviewed as **True positive** or **Inconclusive**; false-positive and unreviewed findings are blocked. Provide an independent escalation reason (10–1500 characters) and click **Escalate finding manually**.
5. Existing incident escalations create an activity entry and link its supporting imported alerts without creating duplicates. Closed incidents are blocked until reopened. New incidents are assigned a unique `INC-DE-...` identifier and begin in **New** status with the suggested priority and explicit unverified-data wording; the normal case management workflow remains in control. Neither an existing incident's priority nor its current status is changed by escalation.
6. Attempting to escalate the same finding to the same case again is rejected. Decisions, escalations, their explanations and detection tuning history persist in SQLite.

### Tuning audit and measurements
Edits to Phase 9 detection rules through the existing local API now append `detection_rule_changes` records containing old and new values and UTC time; no audit row is written for an unchanged value. The Phase 10 panel displays up to 50 recent rule changes and review history entries.

**Review coverage** = number of currently active findings with a saved verdict divided by current finding count. It is *not* a measurement of real-world threat detection accuracy. When a detection rule is disabled or its matching alert IDs change, that previous review is retained in history, but the finding no longer appears in the active queue. The analyst verdict counts are human labels in a synthetic lab—not independent ground truth; Phase 9's six curated fixture metrics remain a separate demonstration.

### Local-only endpoints
- `GET /api/analyst-workflow`: current finding queue, review coverage, human decisions, tuning history and manual escalation totals
- `POST /api/analyst-workflow/{finding_key}/review`: `{"verdict":"True positive","reason":"This lab sequence has repeated authentication failures followed by success.","analyst":"SOC Lab Analyst"}`
- `POST /api/analyst-workflow/{finding_key}/escalate`: `{"mode":"existing","incident_id":"INC-0C03","explanation":"Explicitly associate the offline imported alerts with the lab case.","analyst":"SOC Lab Analyst"}`
- For a new incident choose `"mode":"new"` and `"incident_id":""`.

### Manual smoke test

With your five imported alerts and enabled Phase 9 rules, expect the Phase 10 queue to load **three current findings** if DE-001 minimum events remains **2**. Review the DE-002 finding for `198.51.100.45`, record an **Inconclusive** verdict with a reason, then manually link or create an incident. Inspect the resulting case activity and imported-alert links; verify your former INC-0C03 case was not overwritten. Then change a Phase 9 rule and confirm the old/new values appear in **Detection rule tuning history**. Restart to verify saved verdicts and rule changes remain visible.

**Privacy and safety:** The current dashboard has **no authentication**. Never expose port `8765` publicly; keep it bound to `127.0.0.1`. Do not import sensitive production credentials or personal logs for portfolio demonstrations. No automatic containment, network scans or external security response actions occur.

Run all Python regression tests: `python -X utf8 -m unittest discover -s tests -v`.

## Phase 10B — Safeguarded review UX and regression

Phase 10B improves the existing offline analyst workflow **without modifying existing incident, review or audit records**.

- **Saved verdicts are restored** in the review dropdown when Case Management reloads. The analyst input also restores the name of the analyst who saved the most recent review. This prevents the earlier confusing default of “True positive” appearing for an already-saved “Inconclusive” finding.
- **Escalation controls reflect the saved verdict.** Unreviewed and False positive findings display a clear explanation and their escalation button is disabled. Selecting a different verdict locally does not enable escalation until the new review is explicitly saved with its rationale. The backend independently rejects attempted escalation for an unreviewed or False positive finding.
- **New incident mode** hides the existing-incident selector and explains that a new case will be created in New state with supporting imported alerts. Existing incident mode shows a selector that excludes Closed incidents; the server also rejects manual escalation to Closed cases. Only pressing **Escalate finding manually** initiates creation/linking.
- **Auditable revisions remain preserved.** Changing a saved verdict produces a new review-history entry; restarting does not reset the most recent decision. Rule tuning history and existing incident links are unaffected.

### Smoke test

1. Open the Phase 10 investigation queue and find the already-reviewed DE-002 imported-file finding for `198.51.100.45`. It should display **Inconclusive** as both its saved verdict and selected dropdown value.
2. On an unreviewed finding, select False positive and save with a reason (minimum ten characters). The escalation button becomes disabled with a warning. Changing the dropdown to True positive **without saving** must not unlock escalation.
3. Save the same finding as Inconclusive with a new reason. Confirm the button becomes enabled and the Analyst Review Audit contains both decisions.
4. Select **Create a new incident** and provide a substantive escalation justification. Press **Escalate finding manually**. Confirm a new `INC-DE-...` incident appears, status New, with a detection-escalated audit row and supporting imported-alert links. Existing case statuses/priorities remain untouched.
5. Restart the server and ensure saved verdicts and decisions are still shown accurately.

Automated tests (Windows + Linux CI): `python -X utf8 -m unittest discover -s tests -v`, covering reviewed verdict persistence, false-positive escalation rejection, new incident creation, imported-alert linkage and rule-change audit.

## Blue-network design and Local Mail & Notifications

The SOC Lab dashboard now uses an original **deep navy / cyan blue-network** visual style, including abstract glowing network nodes and curved line artwork. The existing Wazuh SOC Lab identity, incident response workflow, MITRE mapping, cases and SQLite data are retained. The background is an original SVG in `dashboard/soc-network.svg`, served locally by `GET /assets/soc-network.svg`; no third-party image is fetched.

### Open the notification inbox

Launch with `powershell -NoProfile -ExecutionPolicy Bypass -File ".\start-soc.ps1"`, then open `http://127.0.0.1:8765/dashboard` and choose **Mail & Notifications** on the left navigation, or open `http://127.0.0.1:8765/dashboard#mail-centre`.

The page has real searchable and filterable local records sourced from:
- Saved incident activity (notes, escalations, status changes, evidence actions)
- Saved analyst review audit entries
- Saved detection-rule tuning history

The inbox displays Local notifications, Unread, Starred and Linked to incidents counters; All / Unread / Starred / Escalations / Reviews filters; subject, actor, timestamp and full recorded details. Select a record to mark it read and inspect its details. Read/unread and star/unstar preferences are stored in SQLite and persist after restart. Incident-linked records can open a **verified saved-incident summary** and existing printable report.

**This is not a functioning external email service.** There is no SMTP server, send/queue delivery feature, external recipient list, scheduled email, or actual outgoing email. The screenshot-based reference included mail delivery counts and controls; these have deliberately not been imitated with fake data. Real mail delivery, authenticated analyst accounts and delivery failure/retry metrics require a separate, reviewed integration before deployment.

### Local endpoints

- `GET /api/notifications`: the most recent 200 local events with read/star state and local-only delivery status
- `PATCH /api/notifications/state/activity-13`: `{"is_read":true,"is_starred":true}` (valid IDs must refer to an existing local inbox record)
- `GET /assets/soc-network.svg`: original visual artwork

Regression tests cover real notification generation from SQLite incident, review and rule history, invalid updates and persistent read/star state. The Windows launcher verifies the mail API, dashboard markers and artwork. Keep the unauthenticated server bound to `127.0.0.1` only.

### Inbox presentation refinement

The local notification screen now includes a short **Inbox at a glance** row that reports unread/starred/incident-linked totals and the latest real activity. Notification rows include an icon corresponding to their local category and a clearly labelled High attention, Medium attention or Informational badge. These labels are heuristics derived from local event categories, not validated live threat severity.

Saved rule-change JSON is **only transformed for display**: the backend keeps its original structured audit record. The inbox now renders human-readable differences like **Minimum authentication events: 2 → 3**, both in the inbox preview and the detailed notification reader. Other event details remain escaped plain text. This interface-only change does not modify any audit entries, incident statuses, or stored notification preferences.

## SOC Operations Overview (blue-network portfolio landing page)

The **Overview** tab now opens a dedicated SOC operations screen, using the existing blue-network design and original Wazuh SOC Lab branding. On an ordinary launch of `http://127.0.0.1:8765/dashboard`, Overview is selected by default; the `#mail-centre` URL continues to open Mail & Notifications. A direct Overview URL is `http://127.0.0.1:8765/dashboard#soc-overview`.

The cards and charts are **derived from stored lab data, not mock figures**:
- `GET /api/cases`: total persisted and active incidents (active excludes Resolved and Closed), and P1–P4 priority distribution.
- `GET /api/analyst-workflow`: current pending/reviewed findings, review coverage and manual escalation count.
- `GET /api/notifications`: five most recent local activity events with recorded actor and UTC timestamp.
- Embedded synthetic versions: case pass rate, attack detection results, fixture false positives and mean detection delay. Version selection on the existing Detection Lab page updates these indicators.

A readable warning notes that these are offline synthetic measurements, not production Wazuh events. **Explore detections**, **Manage incidents**, **Open analyst queue**, and **View full activity history** actions navigate to the existing working pages; the incident backend, case lifecycle, evidence and saved data remain unchanged.

The overview intentionally does not claim live Wazuh manager connection, active response automation, real-world accuracy or email delivery. If an offline API is unavailable, its affected panel displays a specific error while synthetic test metrics remain available.

## Polished SOC workspaces — complete interface pass

The Overview, Detections, Incidents, Case Management, Activity History, Rules, Reports and About Lab tabs now share the same high-contrast deep-navy/cyan artwork, accessible typography and focused navigation. Previous long-page functionality is retained in its original DOM and scripts; selecting a sidebar tab shows the relevant section instead of requiring repeated scrolling.

- **Overview:** genuine saved local incident/review/activity data, plus a two-state **Live Wazuh / Detection Lab** display. Live Wazuh shows disconnected status and em dashes for missing live measurements. Detection Lab shows the existing synthetic-labelled test results. Changing modes does **not** activate a connection.
- **Detections:** existing ruleset selector, synthetic test-case lanes, results, event and alert selectors, now in a focused workspace.
- **Incidents:** existing synthetic event evidence inspector, clearly marked as a simulated event source.
- **Case Management:** existing saved cases, incident lifecycle fields, evidence, incident audit, analyst review, import and detection-engineering tools.
- **Activity History:** existing database activity filter/search and CSV export; refreshes when the tab is opened.
- **Rules:** framework and detection guidance; the editable Phase 9/10 rule controls remain under Case Management.
- **Reports:** a new saved-incident report gallery retrieved from `GET /api/cases`, linking to the already-supported browser-printable `/reports/<incident-id>` endpoint. The existing synthetic C03 incident narrative remains available.
- **About Lab:** a dedicated status/readiness page listing what works offline and what requires Wazuh manager integration.

These are presentation and navigation changes plus read-only report links; existing SQLite incident, alert, evidence, audit and notification data are left intact. The UI does not claim production-grade manager connectivity, production detector accuracy or external mail delivery.

### Visual acceptance checks

Run `git pull --ff-only origin main` from the outer repository root, restart with `powershell -NoProfile -ExecutionPolicy Bypass -File ".\start-soc.ps1"`, and hard-refresh `http://127.0.0.1:8765/dashboard`. Click each sidebar section and confirm its heading and appropriate existing functional panel are visible. Check `Live Wazuh` shows **Not connected** and unavailable data as dashes. Switch back to `Detection Lab`; confirm synthetic v2 test results appear. In **Reports**, open one saved incident to verify printable HTML still works. Check Case Management still saves records and the Mail screen still restores saved notifications.
