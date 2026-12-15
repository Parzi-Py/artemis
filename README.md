# Artemis

> *Español: [README.es.md](README.es.md) · Documentación en español: [docs/es/](docs/es/)*

**Artemis** is a modular, non-destructive vulnerability assessment and aggregation platform designed for **Kali Linux**. It focuses on high-signal detection, false-positive reduction, seamless integration with standard security tools, and executive-ready reporting.

---

## Key Capabilities

- **Modular Plugin Architecture:** Drop-in Python plugins (`~/.config/artemis/plugins/`) and Python `entry_points` (`artemis.plugins`) with strict `safe` / `intrusive` classification.
- **Native Ecosystem Compatibility:** Wraps and normalizes industry-standard tools instead of reinventing them:
  - **Discovery & Scanning:** Nmap (`-oX`), Nuclei (`-jsonl` + custom YAML templates), `testssl.sh` / `sslyze`, `whatweb` / `wafw00f`, and custom YAML configuration rules.
  - **Import Support:** Ingests results from Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0, and Greenbone/OpenVAS (`python-gvm`).
- **Backport-Aware Intelligence:** Combines **Debian/Ubuntu Security Trackers** (using Debian version semantics) with **NVD API 2.0**, **CVE List V5**, **OSV.dev**, **CISA KEV**, and **FIRST EPSS** to separate severity from confidence.
- **SSVC Prioritization & VEX:** Explicit decision matrix (SSVC) and **OpenVEX** tracking for confirmed false positives (`not_affected`).
- **Executive & Technical Deliverables:**
  - **Primary Output:** Self-contained, formal HTML report (strict CSP, `autoescape=True`, print-to-PDF ready, zero external assets).
  - **Additional Formats:** `json`, `jsonl`, `sarif` (2.1.0), `md`, `ocsf`, and `vex`, plus CI-ready exit codes (`0`/`1`/`2`).
- **Security by Design:** Single network egress gate (`NetworkGate`) with DNS/redirect IP revalidation, no `shell=True`, automatic secret redaction, encrypted local storage (`0700`/`0600`), and explicit `NOT_TESTED` / `INCONCLUSIVE` coverage tracking.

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

**Current Stage:** Architecture, specifications, and documentation completed. Ready to begin **Phase 1 (MVP)** implementation.
