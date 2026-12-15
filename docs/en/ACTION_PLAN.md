# Artemis — Action Plan & Implementation Roadmap

> *Versión en español: [../es/ACTION_PLAN.md](../es/ACTION_PLAN.md)*

This document defines the phased build plan for **Artemis** on **Kali Linux**, including concrete deliverables, dependencies, and exit criteria for every phase. No application code is written until the plan is approved.

---

## Phase 1 — Core Engine, Plugin Loader & Formal HTML Deliverable (MVP)

**Goal:** Deliver a working, tested CLI (`artemis`) with strict scope control, plugin loading, passive + Nmap discovery, basic YAML HTTP rules, and the formal HTML report as the primary output.

### Tasks
1. **Project Packaging & Tooling:**
   - Configure `pyproject.toml` (Python 3.11+, `typer`, `rich`, `pydantic`, `httpx`, `jinja2`, `PyYAML`, `dnspython`, package data for `rules/` and `profiles/`, `artemis` console script, and `artemis.plugins` entry-point group).
   - Pin dependencies with hashes and configure `pytest`, `hypothesis`, and `vcrpy`.
2. **Core Data Contracts (`models.py`):**
   - Implement `Asset`, `Finding` (`schema_version`, `stable_hash`, `evidence`, `confidence`, `status`, `source_plugin`, `ssvc_action`), `NotTested`, and `ScanReport`.
3. **Single Network Egress Gate (`network_gate.py`):**
   - Implement `ScopeGuard` (IPv4/IPv6, CIDR, exclusions, IDN normalization, DNS resolution check, and HTTP redirect revalidation).
   - Implement `RateLimiter` driven by YAML cadence profiles (`passive.yaml`, `low-rate.yaml`, `standard.yaml`) with user overrides in `~/.config/artemis/profiles/`.
4. **Plugin Manager (`plugin_manager.py` + `plugins/base.py`):**
   - Load built-in plugins, installed Python `entry_points` (`artemis.plugins`), and drop-in plugins (`~/.config/artemis/plugins/`).
   - Enforce `safe` vs. `intrusive` gating (`--allow-intrusive`) and external binary checks.
5. **Initial Built-In Plugins:**
   - `passive_ct`: Certificate Transparency (`crt.sh`) + passive DNS enumeration.
   - `nmap_adapter`: Subprocess wrapper (no `shell=True`) running Nmap with `-oX` XML parsing, CPE extraction, and safe NSE script support.
   - `http_rules`: Declarative YAML rule evaluator for HTTP security headers and basic configuration hygiene.
6. **Primary & CI Deliverables:**
   - Implement `html_out.py` using the formal English Jinja2 template (`report_formal.html.j2`, `autoescape=True`, HTTPS-only links).
   - Implement `json_out.py`, Rich console summary (with ANSI sanitization), and CI exit codes (`0`, `1`, `2`, `--fail-on`).
7. **Phase 1 Test Suite:**
   - Property-based tests (`hypothesis`) for `ScopeGuard` (overlapping CIDRs, IPv6, IDN, case sensitivity, redirects).
   - Plugin loader tests and HTML XSS/autoescape security tests.

### Exit Criteria
- `artemis -h` and all subcommand help texts render cleanly in English.
- `artemis plugins list` and `artemis plugins validate` detect built-in and drop-in plugins.
- `artemis scan` produces a valid, CSP-compliant formal HTML report and JSON output against a local lab target.
- All Phase 1 tests pass under `pytest`.

---

## Phase 2 — Local Intelligence, Backport Resolution & External Adapters

**Goal:** Eliminate banner-only false positives, add offline-capable CVE intelligence, and integrate mature Kali Linux assessment tools.

### Tasks
1. **Protected Storage (`storage/`):**
   - SQLite database (with optional SQLCipher encryption), `0700`/`0600` file permissions, configurable retention, `artemis purge`, and automatic redaction of `Authorization`, `Cookie`, and `Set-Cookie` headers.
2. **Intelligence Sync (`intel/`):**
   - `artemis update-db` with incremental sync, exponential backoff, and provenance tracking (source, date, dataset version).
   - Integrate **Debian/Ubuntu Security Trackers** (`python-debian` / `dpkg --compare-versions`), **NVD API 2.0** (env-var API key), **CVE List V5**, **OSV.dev** (`querybatch`), **CISA KEV**, and **FIRST EPSS**.
   - Implement `artemis export-db` / `artemis import-db` with SHA-256 verification for air-gapped environments.
3. **Correlation & SSVC Decision Engine (`matcher.py`, `ssvc.py`):**
   - Resolve Linux package backports via distro trackers first; fall back to normalized product matching with `LOW` confidence and `verify` status.
   - Compute explicit **SSVC** action (`Act`, `Attend`, `Track*`, `Track`) keeping severity and confidence strictly separate.
4. **External Tool Adapters:**
   - `tls_adapter`: Wrapper for `testssl.sh` / `sslyze` with concurrency/spacing controls.
   - `web_fp_adapter`: Wrapper for `whatweb` and `wafw00f`.
   - `nuclei_adapter`: Wrapper for `nuclei -jsonl` supporting custom YAML templates in `~/.config/artemis/nuclei-templates/` and excluding intrusive tags by default.
   - **Authenticated Mode:** SSH/local package inventory inspection for high-accuracy, low-noise vulnerability checks.

### Exit Criteria
- Debian/Ubuntu backport unit tests confirm patched packages are not flagged as false positives.
- `update-db`, `export-db`, and `import-db` work end-to-end with verified hashes.
- External adapters gracefully log `NOT_TESTED` when optional binaries are missing.

---

## Phase 3 — Enterprise Interoperability, Re-Test Diff & SOC Observability

**Goal:** Enable full multi-tool consolidation, continuous re-testing, and Purple Team SOC observability reporting.

### Tasks
1. **Multi-Tool Importers (`plugins/importers/`):**
   - Import Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0, and Greenbone/OpenVAS (`python-gvm`) into unified Artemis `Finding` objects and render them in the formal HTML report.
2. **Additional Output Formats:**
   - `sarif_out.py` (SARIF 2.1.0), `ocsf_out.py` (OCSF / ECS JSONL), `report.md.j2` (Markdown), DefectDojo exporter, and **OpenVEX** (`vex.py`) for confirmed `not_affected` findings.
3. **Re-Test Comparison (`diff.py`):**
   - Implement `artemis diff <scan_a> <scan_b>` using stable finding hashes to classify **new**, **persistent**, and **remediated** vulnerabilities.
4. **SOC Observability Annex:**
   - Optional Section 7 in the HTML report summarizing executed phases, cadence profile used, expected SIEM telemetry, and suggested detection sensors.
5. **Packaging & Supply Chain:**
   - Generate SBOM, sign releases, and verify clean installation on Kali Linux via `pipx install .`.

### Exit Criteria
- Importing reports from Nmap/Nuclei/ZAP/Burp produces a consolidated formal HTML + SARIF deliverable.
- `artemis diff` accurately tracks remediation across two consecutive scans.
- Clean `pipx install .` verified on Kali Linux.
