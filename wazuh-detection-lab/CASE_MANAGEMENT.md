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
