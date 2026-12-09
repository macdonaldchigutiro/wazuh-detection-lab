# Wazuh SOC Lab — Detection Engineering & Incident Response

An **offline-first, Windows-friendly SOC portfolio application** with a separate, opt-in **read-only Wazuh Indexer collector** ready for future integration. The synthetic lab, saved case investigations and real-alert import pipeline are clearly separated.

![Two-laptop Wazuh SOC architecture](docs/architecture.svg)

## Run on macOS, Linux or Windows

The **same local SOC application** now has a standard-library Python launcher at the repository root:

```bash
python3 start_soc.py --check
python3 start_soc.py
```

On Windows you can use `python` rather than `python3`. The `--check` option validates Python and project files **without starting services or connecting to Wazuh**. The regular command regenerates the synthetic dashboard and launches the SQLite case server at `http://127.0.0.1:8765/dashboard`; stop with Ctrl+C. Use `--no-browser` to open the browser yourself. Python **3.10+** is required; 3.13 is our tested Windows baseline.

The portable launcher checks that port 8765 is free, waits for the local `/api/health` endpoint to return OK, and only then opens the browser. If an existing process owns the port, it stops with a clear message instead of killing that process. These checks make startup behaviour consistent across Windows, macOS and Linux.\n\nThe existing `start-soc.ps1` remains available for the more extensive Windows-specific startup checks and lifecycle management. The portable launcher intentionally does **not** install Wazuh, enable remote access, start the collector, or transfer the local SQLite database between computers. For a move to another laptop, make an encrypted backup using `tools/backup_soc.py` and verify it before restoration. Keep the SOC web server on localhost because it has no authentication.

A MacBook can run the **custom SOC app natively on macOS**, but the full **Wazuh Manager + Indexer + Wazuh Dashboard** should run in a compatible Linux VM or on a Linux server. The two components have different operating-system requirements.

## Start on Windows

Prerequisites: Python 3.13, PowerShell, a trusted local machine. Run from **this repository root**:

```powershell
git pull --ff-only origin main
powershell -NoProfile -ExecutionPolicy Bypass -File ".\start-soc.ps1"
```

Open **http://127.0.0.1:8765/dashboard**. The launch script regenerates the dashboard and starts the localhost-only SQLite incident server.

## What works now

- Synthetic sign-in and MFA attack scenarios; v2 emulator benchmark **8/8** (v1: 7/8). This is not a live Wazuh detection result.
- Triage, incident lifecycle, case notes, analyst review, manual escalation, evidence with SHA-256, audit history and reports.
- Offline Wazuh `alerts.json` JSON/NDJSON import, hash deduplication and source-IP correlation.
- Blue-network dashboard, local Mail & Notifications (not external email), and saved report viewer.
- **Optional separate Wazuh Indexer collector** with authenticated read-only HTTPS queries, verified CA certificates, overlapping polling windows, stable pagination and persistent SQLite watermark. Nothing connects until you configure and explicitly run it.
- Browser triage annotations now save to SQLite as well; old browser annotations migrate to SQLite when the corresponding simulated case is opened.
- Portable SOC backup ZIP with SQLite online snapshot and SHA-256 manifest.

## System architecture

```text
Windows laptop (SOC app: 127.0.0.1:8765)
  ├── Python simulator / case manager / SQLite
  ├── UI: Detection Lab OR Live Wazuh (disconnected until integration)
  └── optional read-only collector CLI
          │ authenticated HTTPS + verified CA (via trusted VPN/SSH tunnel)
          ▼
MacBook Apple Silicon (Ubuntu ARM64 VM) OR private Linux cloud VM
  ├── Wazuh manager  ─── Wazuh Indexer ─── Wazuh Dashboard
  ▲         ▲                     │
  │         │                     └── read-only alert searches → collector → SQLite
  │         │
  └── Test agent (Mac / Windows / Linux) sends telemetry to manager
```

See [full architecture](docs/architecture.md), including ports, security boundaries, MacBook sizing and cloud considerations.

## Read-only collector setup (after manager/indexer exists)

The collector uses the **Wazuh Indexer API**, not the manager management API, because alert documents are indexed in `wazuh-alerts-*`. It is not started by `start-soc.ps1`.

1. Establish a **trusted private network or SSH tunnel** to the Indexer. Do **not** expose indexer port 9200 or Wazuh API port 55000 publicly.
2. Create an Indexer principal authorised only to search the Wazuh alerts index (no write, index admin or cluster admin privileges).
3. Obtain the correct CA PEM and ensure the certificate hostname/IP identity matches the collector endpoint.
4. Set environment variables in the terminal (never commit credentials):
   - `WAZUH_INDEXER_URL=https://127.0.0.1:9200` for a locally trusted TLS tunnel or `https://<private-ip>:9200`
   - `WAZUH_INDEXER_USERNAME`, `WAZUH_INDEXER_PASSWORD`
   - `WAZUH_INDEXER_CA` (absolute path to trusted CA PEM)
   - `WAZUH_INITIAL_SINCE` (optional timezone-aware ISO 8601 for first backfill)
5. Run the **read-only connection check first** from the inner `wazuh-detection-lab` folder:
   ```powershell
   python -X utf8 tools/wazuh_collector.py --check
   ```
   This performs a zero-result Indexer search to verify HTTPS/TLS, authentication and search permissions. It does **not** import alerts or change the SQLite checkpoint. A successful check means the Indexer search is reachable, **not** that a test agent or any detection rule has been validated.
6. Once the check succeeds, explicitly import alerts:
   ```powershell
   python -X utf8 tools/wazuh_collector.py
   ```
   Re-run manually to fetch new indexed alerts. Automatic polling remains disabled until a scheduled collector is separately configured, tested and approved.

The CLI saves the last successful observed timestamp in `wazuh_collector_checkpoint`. It replays a 10-minute overlap and uses the existing imported-alert SHA-256 deduplication. An interrupted run leaves the checkpoint unchanged. **Caveats:** the Indexer must support sorting by `timestamp` and sortable `id`; late indexing beyond the overlap can be missed, and a source with more than 10,000 matching hits per run needs bounded backfill tuning. A test-manager connection is needed before claiming real coverage. This collector intentionally does not configure polling schedules or create incidents automatically.

## Back up everything important

From the inner `wazuh-detection-lab` folder:

```powershell
python -X utf8 tools/backup_soc.py
```

A ZIP is saved in `backups/` (excluded from Git). It contains an online-consistent SQLite snapshot with incidents, evidence, notes, analyst reviews, audit history, detection rules, alerts, notification state, triage notes, and collector checkpoints; plus the synthetic lab fixture files and a SHA-256 manifest. Treat this ZIP as sensitive. Copy it to encrypted private storage. To restore, stop the SOC service, back up the existing DB, verify the ZIP hashes and replace the SQLite DB from the archive; never overwrite a running database.

## Tests

```powershell
cd .\wazuh-detection-lab
python -X utf8 tools/lab.py
python -X utf8 -m unittest discover -s tests -v
```

GitHub Actions runs the simulator and Python regression suite on Windows and Ubuntu. **Browser acceptance remains a manual check on your actual Windows machine:** visit all eight main screens, verify the correct data and workflows, restart and confirm persistence. No repository CI test can honestly claim that your local browser has already been checked.

## Security notice

This is **not a production SOC platform**. The local dashboard has no account authentication and must stay on `127.0.0.1`. Synthetic detection benchmark accuracy is not a real SIEM performance claim. External email delivery, live agent monitoring and automated response are not enabled. Do not commit `.env`, passwords, local databases, backups or incident evidence.

See [application README](wazuh-detection-lab/README.md) and [case management guide](wazuh-detection-lab/CASE_MANAGEMENT.md).
