# Lightweight Cross-Platform EDR for Linux and Windows

An open-source, lightweight Endpoint Detection and Response (EDR) agent built in Rust with **one shared core** (`edr-core`) fed by thin platform sensors: **eBPF (Aya)** on Linux and **ETW (`ferrisetw`)** on Windows.

## Architecture

```
Linux Sensors (eBPF / Aya) ──┐
                             ├──► Shared Rust Core (edr-core, 80%+ of code)
Windows Sensors (ETW) ───────┘      ├─ ProcessTree (pid, start_time_ms) + lineage
                                    ├─ DetectionEngine (YAML rules + MITRE ATT&CK)
                                    ├─ ResponseDispatcher (Monitor / Dry-Run / Enforce + Circuit Breaker)
                                    ├─ SQLite Storage (alerts, responses, context_events)
                                    └─ axum REST API + Live Web Dashboard
```

## Workspace Crates

| Crate | Purpose |
|---|---|
| `crates/edr-core` | Shared `Event` model, `ProcessTree`, YAML `DetectionEngine`, `ResponseDispatcher`, SQLite `Storage`, `axum` REST API & dashboard |
| `crates/edr-sensor-windows` | Windows ETW sensor (`ferrisetw`) for Process, Network, File, and Registry providers |
| `crates/edr-respond-windows` | Windows responder (`TerminateProcess`, SHA-256 quarantine vault, `netsh advfirewall` isolation) |
| `crates/edr-sensor-linux` | Linux eBPF (Aya) ring-buffer sensor adapter |
| `crates/edr-respond-linux` | Linux responder (`SIGKILL`, quarantine, `nftables` isolation) |
| `crates/edr-agent` | Main agent binary (`edr-agent`) |

## Quick Start

```bash
# Run unit & integration tests
cargo test --workspace

# Run in Monitor mode (default, safe) with live dashboard on http://127.0.0.1:8080
cargo run --release -p edr-agent -- --mode monitor --rules rules

# Replay sample attack fixture
cargo run -p edr-agent -- --mode monitor --rules rules --replay fixtures/attack_replay.jsonl
```

## Safety Guardrails
- **Monitor Mode by Default**: Never auto-kills or isolates unless explicitly switched to `enforce`.
- **Protected-Process List**: Blocks termination of `System`, `lsass.exe`, `csrss.exe`, `services.exe`, `svchost.exe`, `systemd`, `init`, `sshd`, and self PID.
- **Circuit Breaker**: Automatically halts automated responses if `max_actions_per_minute` is exceeded.
- **Dry-Run & Analyst Approve/Undo**: Every pending/executed response can be reviewed, approved, or undone from the dashboard.
