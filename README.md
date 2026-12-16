# Artemis

> *Español: [README.es.md](README.es.md) · Documentación en español: [docs/es/](docs/es/)*

**Artemis** is a modular, non-destructive vulnerability assessment and aggregation platform designed for **Kali Linux**. It focuses on high-signal detection, false-positive reduction, seamless integration with standard security tools, and executive-ready reporting.

---

## Installation (Kali Linux)

### Option 1: Global CLI Install (Recommended)
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis
pipx install .
artemis -h
```

### Option 2: Virtual Environment (Development & Tests)
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Quick Start (3 Steps)
```bash
# 1. Inspect available plugins and binary status
artemis plugins list

# 2. Download CISA KEV, FIRST EPSS, and Debian Security Tracker intel (run once / periodically)
artemis update-db

# 3. Run your first scan (default output: ./artemis-reports/<scan_id>.html)
artemis scan -t http://127.0.0.1:3000 -p standard -f html,json -o ./reports -n local-lab
```

> **How it works in 30 seconds:** Artemis runs safe discovery first (Nmap `-sV` + optional OS/UDP, passive `crt.sh`/DNS), automatically derives web URLs from open HTTP/HTTPS ports for `web-fp`, `tls-adapter`, `http-rules`, and `nuclei`, enriches discovered CPEs/versions against NVD 2.0, KEV, EPSS, Debian backports, and offline advisories, and outputs one consolidated formal report.

### Installing Plugins
- **Drop-in Python plugins:** copy `.py` files into `~/.config/artemis/plugins/` and run `artemis plugins validate`.
- **Packaged plugins (`entry_points`):** `pipx inject artemis-vuln <package>` (or `.venv/bin/pip install <package>`).
- **Custom Nuclei templates, rules & advisories:** place files in `~/.config/artemis/nuclei-templates/`, `~/.config/artemis/rules/`, or `~/.config/artemis/advisories/`.
- **Optional Kali binaries:** `sudo apt install -y nmap nuclei testssl.sh whatweb wafw00f`.

---

## Key Capabilities

- **Modular Plugin Architecture:** Drop-in Python plugins (`~/.config/artemis/plugins/`) and Python `entry_points` (`artemis.plugins`) with strict `safe` / `intrusive` classification.
- **Native Ecosystem Compatibility:** Wraps and normalizes industry-standard tools instead of reinventing them:
  - **Discovery & Scanning:** Nmap (`-oX`), Nuclei (`-jsonl` + custom YAML templates), `testssl.sh` / `sslyze`, `whatweb` / `wafw00f`, and custom YAML configuration rules.
  - **Import Support:** Ingests results from Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0, and Greenbone/OpenVAS (`python-gvm`).
- **Backport-Aware Intelligence:** Combines **Debian/Ubuntu Security Trackers** (using Debian version semantics) with **NVD API 2.0**, **CVE List V5**, **OSV.dev**, **CISA KEV**, and **FIRST EPSS** to separate severity from confidence.
- **SSVC Prioritization, VEX & AI Triage:** Explicit decision matrix (SSVC), **OpenVEX** tracking for confirmed false positives (`not_affected`), offline `advisory-correlator`, and optional local-credentialed defensive AI triage (`artemis ai-analyze` for Gemini, Claude, and DeepSeek with automatic secret redaction).
- **Cadence & Stealth Profiles:** Built-in YAML profiles (`passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid`, `stealth-high`) controlling concurrency, request rate, jitter, Nmap timing, decoys, and User-Agent rotation. Stealth profiles are oriented toward **SOC/Blue Team detection exercises**.
- **Executive & Technical Deliverables:**
  - **Primary Output:** Self-contained, formal HTML report (strict CSP, `autoescape=True`, print-to-PDF ready, zero external assets).
  - **Additional Formats:** `json`, `jsonl`, `sarif` (2.1.0), `md`, `ocsf`, and `vex`, plus CI-ready exit codes (`0`/`1`/`2`).
- **Security by Design:** Single network egress gate (`NetworkGate`) with DNS/redirect IP revalidation, no `shell=True`, automatic secret redaction, encrypted local storage (`0700`/`0600`), and explicit `NOT_TESTED` / `INCONCLUSIVE` coverage tracking.
- **Encrypted Local Operation Log:** `LocalAuditLog` (`src/artemis/core/audit.py`) maintains a strictly local, Fernet-encrypted log for debugging and post-incident analysis. It records no operator identity, authorization ID, target IP/domain, or findings; it is never transmitted over the network.

> **Technical note on evasion:** Stealth profiles **do not** use TCP fragmentation (`-f`), TTL manipulation (`--ttl`), or MAC spoofing (`--spoof-mac`). On modern networks with Suricata/Zeek, these techniques trigger protocol-anomaly alerts and produce the opposite of the intended effect. Effective evasion is based on reducing traffic density (slow timing), adding jitter, rotating User-Agent, and avoiding redirects that could reveal out-of-scope infrastructure.

---

## Language Policy

- **CLI & Tool Interface:** **English by default** (commands, flags, `-h`/`--help`, console output, and default report labels).
- **Documentation:** Maintained in both **English** (`docs/en/`) and **Spanish** (`docs/es/`).

---

## Documentation Index

| Document | English | Español |
| :--- | :--- | :--- |
| **Architecture & Plugin System** | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) | [docs/es/ARCHITECTURE.md](docs/es/ARCHITECTURE.md) |
| **Action Plan & Roadmap** | [docs/en/ACTION_PLAN.md](docs/en/ACTION_PLAN.md) | [docs/es/ACTION_PLAN.md](docs/es/ACTION_PLAN.md) |
| **User Manual** | [docs/en/USER_MANUAL.md](docs/en/USER_MANUAL.md) | [docs/es/USER_MANUAL.md](docs/es/USER_MANUAL.md) |
| **CLI `-h` Reference** | [docs/en/CLI_HELP.md](docs/en/CLI_HELP.md) | [docs/es/CLI_HELP.md](docs/es/CLI_HELP.md) |

---

## Project Status

**Current Stage:** Phases 1–4 implemented (CLI, `NetworkGate`, Nmap 2-stage + CPE/CVE correlation, KEV/EPSS/Debian backport intel, SSVC/OpenVEX, HTML/SARIF/OCSF/DefectDojo deliverables, `diff`, `advisory-correlator`, and defensive `ai-analyze`). Verified on Kali Linux (`pytest`).