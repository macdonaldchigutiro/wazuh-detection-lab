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
