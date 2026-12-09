# Wazuh SOC Lab — Deployment architecture

## Recommended topology

```mermaid
flowchart LR
    A["Windows laptop<br/>Local SOC application<br/>127.0.0.1:8765"] -->|read-only HTTPS / verified TLS| I["Wazuh Indexer API<br/>9200 via VPN / tunnel"]
    T["Mac / Windows / Linux<br/>test agent"] -->|agent events 1514/TCP; enrollment 1515/TCP| M["Wazuh manager"]
    M -->|Filebeat TLS| I
    I --> D["Wazuh dashboard"]
    I -->|indexed alerts / search_after| C["Local collector on Windows"]
    C -->|dedup + checkpoint| S["SQLite incident & alert storage"]
    S --> A
```

The diagram is a **proposed system**, not an assertion that the manager is already running.

### MacBook-compatible manager deployment

- **Apple Silicon MacBooks (M1/M2/M3/M4/M5):** use a Linux **ARM64/AArch64** Ubuntu 24.04 virtual machine (for example with UTM or Parallels). Wazuh manager, indexer and dashboard support Linux ARM64. Avoid trying to install the central Linux services directly on macOS; macOS supports the agent.
- **Intel MacBook:** use an x86_64 Ubuntu 24.04 VM.
- **Resources:** for a small all-in-one stack, target **4 vCPU, 8 GiB RAM minimum, 50 GiB storage** based on Wazuh quickstart for 1–25 agents; **12–16 GiB VM RAM and 80–100 GiB disk** is more comfortable when running the MacBook and several agents. Size to actual telemetry and retention.
- Install three core components on the Linux VM: **Wazuh manager** (rules/decoders/agent management), **Wazuh Indexer** (searchable alerts) and **Wazuh Dashboard** (built-in native UI).
- Run a single controlled **test agent** on another VM or workstation; agents can include Apple Silicon macOS endpoints.
- For local testing, use a private LAN or VM NAT/host-only network, reachable by the test agent and collector. Never expose Wazuh admin APIs directly to the internet.

### Private cloud alternative

Use one small Linux VM (Ubuntu ARM64 or x86_64; 4 vCPU, 8 GiB RAM, 80+ GiB disk) with the same three Wazuh components. Restrict inbound access with a firewall and private VPN (for example WireGuard/Tailscale) and expose only the minimum agent enrollment/data ports on that private network. Consider snapshot/volume charges, bandwidth and provider security policies. The codebase supports a secure tunnel to an Indexer private address.

### Trust boundaries and ports

| Connection | Port | Access |
|---|---|---|
| SOC browser → SOC app | 8765/TCP | **Loopback only** (127.0.0.1) |
| Test agent → Wazuh manager | 1514/TCP | Trusted agent network |
| Test agent enrollment → manager | 1515/TCP | Restricted to trusted agent network |
| Manager API | 55000/TCP | Trusted admin only; not public |
| Collector → Indexer API | 9200/TCP | **Read-only**, authenticated TLS; VPN/tunnel only |
| User → Wazuh Dashboard | 443/TCP or configured | HTTPS; VPN/admin network only |

### Collector semantics

The explicit collector CLI queries the Wazuh Indexer for `wazuh-alerts-*` documents. It sorts ascending by timestamp and alert ID with `search_after`, persists the greatest successfully processed timestamp, and fetches an additional overlapping 600-second window on subsequent runs. Each imported document is deduplicated against an existing SHA-256 hash in SQLite. A failed poll or full-page limit does not advance the checkpoint. The persisted watermark is tied to a local configured collector source; **do not switch independent clusters using one SQLite collector checkpoint without reconfiguring the source**. Delayed indexing beyond the overlap cannot be guaranteed; use a larger overlap or PIT/sequence-based reconciliation for rigorous production semantics.

The CLI requires HTTPS, a verified CA certificate, an authenticated read-only Indexer account and a **literal private IP** endpoint. Cloud hosts must be accessed over a private IP or localhost tunnel, not over a publicly reachable API. Never accept `verify=False` or `-k` in the collector.

### Before describing the system as integrated

1. Install the Linux server or VM and take a baseline snapshot.
2. Enroll one test agent and verify agent telemetry in the Wazuh dashboard.
3. Validate the read-only Indexer role, index-field mappings and TLS identity.
4. Run the collector twice, check checkpoints and duplicate counts, then test restart/retry.
5. Compare imported results against Wazuh native alert counts and investigate delayed/duplicated events.
6. Perform a Windows browser walkthrough and test all eight screens; verify SQLite restore from backup.
