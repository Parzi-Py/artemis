# Artemis — Software Architecture & Plugin Specification

> *Versión en español: [../es/ARCHITECTURE.md](../es/ARCHITECTURE.md)*

## 1. Design Principles

1. **Detection over Exploitation:** Artemis identifies, validates, correlates, and prioritizes vulnerabilities without executing destructive exploits. Exploit-DB is used strictly as an offline reference.
2. **Standards-Aligned:** Methodology and reporting align with **NIST SP 800-115**, **PTES**, **OWASP WSTG**, **CVSS v4.0/v3.1**, **SSVC**, **SARIF 2.1.0**, and **OpenVEX**.
3. **Single Network Egress Gate:** Every outbound connection passes through `NetworkGate` to enforce target scope, DNS/redirect IP revalidation, and rate-limiting profiles (`passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid`, `stealth-high`).
4. **Explicit Coverage Transparency:** Unexecuted or inconclusive checks are always recorded as `NOT_TESTED` or `INCONCLUSIVE`—never silently omitted.
5. **Security of the Tool Itself:** No `shell=True` subprocesses, strict `ipaddress`/`idna` validation, Jinja2 `autoescape=True`, HTTPS-only report links, ANSI sanitization, secret redaction, and encrypted local storage (`0700`/`0600`).
6. **English-First Tooling:** All CLI commands, flags, `-h` outputs, and logs default to English.

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    A["CLI (artemis) + YAML Profiles (passive / low-rate / standard / stealth-low / stealth-mid / stealth-high)"] --> B["NetworkGate (Scope Guard + DNS/Redirect Check + Rate Limiter)"]
    B --> C["Plugin Manager (entry_points + ~/.config/artemis/plugins/)"]
    C --> C1["Discovery: crt.sh, DNS, Nmap (-oX), whatweb/wafw00f"]
    C --> C2["Analyzers: Nuclei (-jsonl), testssl/ssl, YAML Rules, Auth SSH, Advisory Correlator"]
    C --> C3["Importers: Nmap XML, Nuclei JSONL, ZAP, Burp, SARIF, Greenbone"]
    C1 & C2 & C3 --> D["Normalizer (Asset / Finding / NotTested + schema_version)"]
    D --> E["Local Intelligence Engine (SQLite)"]
    E --> E1["Debian/Ubuntu Security Trackers + dpkg Version Semantics"]
    E --> E2["NVD 2.0 + CVE List V5 + OSV.dev + CISA KEV + FIRST EPSS + Offline Advisories"]
    E1 & E2 --> F["Decision Engine (SSVC) + Confidence Scoring + OpenVEX"]
    F --> G["Protected Storage (Local DB + Secret Redaction + Hash Diff)"]
    G --> H["Exporters: Formal HTML (Primary), JSON, SARIF 2.1.0, MD, OCSF, VEX, DefectDojo"]
    G --> I["Optional Defensive AI Triage (AIClient: Gemini / Claude / DeepSeek with prior redaction)"]
```

---

## 3. Extensible Plugin & Compatibility Architecture

Artemis uses a **3-tier extensibility model** so analysts can add custom checks or plug in existing Kali tools with minimal friction.

### Tier 1 — Python Plugins (`PluginBase`)
Discovered automatically from two sources:
1. **Standard Python Entry Points:** Third-party packages declaring `[project.entry-points."artemis.plugins"]` in `pyproject.toml` (installed via `pip` or `pipx inject artemis-vuln <pkg>`).
2. **Local Drop-In Directory:** Standalone Python files placed in `~/.config/artemis/plugins/`.

**Plugin Contract (Conceptual):**
- `name`: Unique identifier (e.g., `nmap-discovery`, `http-headers`).
- `version`: Semantic version string.
- `category`: `discovery` | `analyzer` | `importer` | `exporter`.
- `safety`: `safe` (default) | `intrusive` (requires explicit `--allow-intrusive`).
- `requires_binaries`: External tools checked before execution (e.g., `["nmap"]`).
- `run(context) -> PluginResult`: Returns normalized `Asset`, `Finding`, and `NotTested` records.

### Tier 2 — Native Compatibility with External Tool Ecosystems (Zero Python Required)

| Ecosystem | Integration Mechanism | User Drop-In Path / Flag |
| :--- | :--- | :--- |
| **Nuclei YAML Templates** | Executed via `nuclei_adapter` (`-jsonl`), excluding intrusive tags by default. | `~/.config/artemis/nuclei-templates/` |
| **Nmap NSE Scripts** | Executed via `nmap_adapter` (`-oX`) with safe-category allowlisting. | `~/.config/artemis/nse/` or `--nmap-scripts` |
| **Custom YAML Config Rules** | Native declarative rules for HTTP security headers, cookies, and policies. | `~/.config/artemis/rules/*.yaml` |
| **Offline Advisory Catalogs** | Strictly read-only passive correlation (`advisory-correlator`) against discovered CVEs/CPEs, KEV, and EPSS thresholds without active traffic or exploit execution. | `~/.config/artemis/advisories/*.{json,yaml}` |
| **External Scanner Reports** | Importer plugins ingesting Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0, and Greenbone (`python-gvm`). | `artemis import --from <format> <file>` |

### Tier 3 — Plugin Lifecycle & Verification
- `artemis plugins list`: Displays installed plugins, origin (`builtin`, `entrypoint`, `drop-in`), safety level, and binary availability.
- `artemis plugins validate`: Validates YAML rule syntax and plugin metadata before running scans.

---

## 4. Core Data Model (Normalized Contracts)

Every plugin emits strongly typed records (`schema_version` included for forward compatibility):

- **`Asset`:** `id`, `name`, `address`, `os`, `services[]`, `cpe[]`, `technologies[]`, `waf_detected`.
- **`Finding`:**
  - Identity: `id`, `stable_hash` (hash of `asset + check/CVE + port/path` for `diff`), `schema_version`, `source_plugin`.
  - Risk & Triage: `severity` (`critical|high|medium|low|info`), `priority` (int), `status` (`confirmed|verify|not_affected`), `confidence` (`HIGH|MEDIUM|LOW`), `ssvc_action` (`Act|Attend|Track*|Track`).
  - Technical Context: `asset`, `location`, `cvss` (`version`, `score`, `vector`), `epss`, `kev`, `cve[]`, `cwe[]`, `evidence_type`, `evidence` (redacted), `description`, `remediation`, `references[]` (HTTPS-only).
- **`NotTested`:** `check`, `asset`, `reason` (e.g., timeout, missing binary, unauthenticated mode).

---

## 5. Vulnerability Intelligence & Prioritization

| Source | Primary Role | Notes |
| :--- | :--- | :--- |
| **Debian / Ubuntu Security Tracker** | Ground truth for Linux package backports | Takes precedence over raw banners/NVD for distro packages; uses `python-debian` / `dpkg --compare-versions`. |
| **NVD API 2.0** | CVSS scores, CPE mappings, descriptions | API key via env var (`ARTEMIS_NVD_API_KEY`); missing CVSS ≠ no risk. |
| **CVE List V5** | Canonical CVE metadata | Authoritative fallback and enrichment. |
| **OSV.dev** | Ecosystem package vulnerabilities | Queried in batches (`querybatch`). |
| **CISA KEV** | Confirmed active exploitation | Conditionally cached locally and cross-referenced in `advisory-correlator` (`SSVC = Act`). |
| **FIRST EPSS** | 30-day exploitation probability | Combined with CVSS and KEV in SSVC and high-probability alerting (`EPSS >= 0.50`) in `advisory-correlator`. |
| **Offline Advisories / References** | Passive metadata correlation only | Read-only cross-reference (`src/artemis/plugins/exploit_adapter.py` → `AdvisoryCorrelatorPlugin`) with HTTPS references and SOC observability guidance; no RPC connection or exploit execution. |

**Separation of Severity and Confidence:** Low-confidence findings (e.g., banner-only match without backport confirmation) are flagged as `verify` for manual review—never silently downgraded.

---

## 6. Local Operation Log

Artemis maintains a **strictly local, encrypted operation log** (`~/.local/share/artemis/audit/artemis.audit.enc`, `0600` file, `0700` directory) implemented in `src/artemis/core/audit.py` (`LocalAuditLog`).

- **Recorded fields:** timestamp, level, module name, debug message, and operation duration.
- **Excluded fields:** operator identity, authorization ID, target IP/domain, findings, and scan results.
- **Boundaries:** never transmitted over the network, never embedded in reports, and never hash-chained for attribution.
- **Encryption key:** loaded from `ARTEMIS_AUDIT_KEY` or a local `audit.key` (`0600`), never stored in YAML configuration files.

---

## 7. AI-Assisted Defensive Triage (`AIClient`)

`src/artemis/core/ai_client.py` implements a unified client (`AIClient`) for post-scan defensive triage (`artemis ai-analyze` or `--ai-provider` in `artemis scan`), supporting **Google Gemini**, **Anthropic Claude**, and **DeepSeek**:

- **Strictly local credentials:** API keys are read exclusively from session environment variables (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`). They are never stored in SQLite, YAML configs, or local logs.
- **In-transit and error key protection:** All requests use HTTPS with mandatory TLS verification and send API keys exclusively via HTTP headers (`x-goog-api-key`, `x-api-key`, or `Authorization: Bearer`), never in URL query parameters. HTTP error messages are sanitized before display.
- **Pre-transmission sanitization & redaction:** Before serialization, `AIClient._sanitize_report` strips operator attribution fields (`operator`, `auth_id`) and applies `redact_text` (`src/artemis/storage/redaction.py`) to mask Bearer/Basic tokens, cookies, and secrets.
- **Defensive-only framing:** The structured prompt requests false-positive analysis (accounting for distro backports and confidence), SSVC/KEV/EPSS risk prioritization, non-destructive verification steps, concrete remediation, and `NOT_TESTED` / `VERIFY` warnings.

---

## 8. Execution Lifecycle (`artemis scan`)

When an operator runs `artemis scan`, execution follows a deterministic 7-step pipeline:

1. **Configuration & Profile Loading:** Merges optional `-c <yaml>` with CLI flags and loads the cadence/stealth profile (`passive`, `low-rate`, `standard`, `stealth-*`).
2. **Scope Initialization (`ScopeGuard` + `NetworkGate`):** Parses targets and exclusions (`-x`), validates IPs/hostnames/CIDRs, and enforces DNS/redirect IP revalidation and rate limits.
3. **Plugin Selection:** `PluginManager` filters built-in, `entry_points`, and drop-in plugins by `--plugins`, `--exclude-plugins`, `--allow-intrusive`, binary availability, and active/passive profile rules.
4. **Discovery & URL Derivation:** `passive-ct` and `nmap-discovery` (Stage 1 ports/versions/CPE/OS; Stage 2 safe NSE scripts skipping `tcpwrapped`) populate `ScanContext.discovered_assets`. `collect_web_urls()` automatically derives `http(s)://` URLs from open web ports so `web-fp`, `tls-adapter`, `http-rules`, and `nuclei` run seamlessly.
5. **Asset Merging & Intelligence Correlation:** `_merge_asset()` combines attributes without overwriting OS/services/CPEs. Discovered CPEs and service versions are correlated against `cve_cache` / NVD API 2.0 (unless `--no-nvd`), CISA KEV, FIRST EPSS, Debian backports, and `advisory-correlator`.
6. **Prioritization, Redaction & Storage:** `ssvc.py` assigns `Act`/`Attend`/`Track*`/`Track`, `redaction.py` masks secrets, `db.py` persists the scan (`0700`/`0600`), and `LocalAuditLog` records minimal non-attributable operation events.
7. **Deliverables & Optional AI Triage:** Renders requested formats (`html` default, `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo`) and optionally runs `AIClient` defensive triage (`--ai-provider`).

---

## 9. Deliverable Architecture

- **Primary Deliverable (`html`):** Formal, executive-grade dark-slate HTML report (`report_formal.html.j2`) with serif headings, clean tabular sans-serif body, rectangular navigation/badges, strict CSP (`default-src 'none'; style-src 'unsafe-inline'`), `autoescape=True`, HTTPS-only link rendering, print-friendly light theme (`@media print`), and an optional **SOC Observability Annex**. Also includes a formal HTML comparison report (`diff_formal.html.j2`) for `artemis diff`.
- **Secondary Deliverables:** `json`, `jsonl`, `sarif` (2.1.0), `md`, `ocsf`, `vex` (OpenVEX), and `dojo` (DefectDojo Generic Findings JSON), selectable via `--format html,sarif,dojo`, plus `*.ai-analysis.md` for optional AI defensive triage output.

---

## 10. Directory Layout

```text
artemis/
├── pyproject.toml
├── README.md / README.es.md
├── docs/
│   ├── en/                         # English architecture, plan, user manual, CLI -h
│   └── es/                         # Spanish architecture, plan, user manual, CLI -h
├── tests/                          # pytest, hypothesis (scope/IPv6/IDN), vcrpy
└── src/artemis/
    ├── cli.py                      # English CLI entry point (`artemis`)
    ├── models.py                   # Pydantic data models
    ├── network_gate.py             # ScopeGuard + DNS/redirect validation + rate limiter
    ├── plugin_manager.py           # Entry-point & drop-in plugin loader
    ├── core/                       # Encrypted LocalAuditLog (audit.py) + AI client (ai_client.py)
    ├── profiles/                   # Built-in YAML cadence profiles (passive, low-rate, standard, stealth-*)
    ├── rules/                      # Built-in YAML configuration rules (package data)
    ├── plugins/                    # Built-in plugins, tool adapters, passive correlator & importers
    ├── intel/                      # Local DB sync, Debian/Ubuntu tracker, NVD/OSV/KEV/EPSS
    ├── decision/                   # SSVC prioritization & OpenVEX filtering
    ├── storage/                    # Protected SQLite, hash diff, secret redaction
    └── reporting/                  # Formal HTML template (primary) + JSON/SARIF/MD/OCSF/Dojo/Console
```
