# Artemis — User Manual

> *Versión en español: [../es/USER_MANUAL.md](../es/USER_MANUAL.md)*

---

## 0. What Artemis Does & How a Scan Flows (Start Here)

If this is your first time using Artemis, think of it as an **orchestrator, normalizer, and intelligence correlator** rather than a replacement for Nmap or Nuclei:

1. **Scope & Cadence Control (`NetworkGate`):** Validates every IP/domain/CIDR, excludes out-of-scope hosts (`-x`), and applies your chosen speed/stealth profile (`-p`).
2. **Discovery (`passive-ct`, `nmap-discovery`, `web-fp`):**
   - Runs **Nmap `-sV` automatically** (do not pass `-sV`) to find open ports, service versions, CPEs, and optionally OS (`--os-detect`).
   - Automatically derives `http://` and `https://` URLs from discovered web ports (or from explicit URLs in `-t`) so `web-fp`, `tls-adapter`, `http-rules`, and `nuclei` can test them.
3. **Intelligence & Prioritization:** Cross-references discovered CPEs, service banners, and Debian/Ubuntu packages against **NVD 2.0**, **CISA KEV**, **FIRST EPSS**, **Debian Security Tracker**, and local offline advisories (`advisory-correlator`), assigning **SSVC** actions (`Act`, `Attend`, `Track*`, `Track`).
4. **Unified Deliverables (+ Optional AI Triage):** Saves the scan to a protected local SQLite DB (`0700`/`0600`) and writes a self-contained formal HTML report (plus optional `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo`, or `ai-analyze`).

### First Scan in 3 Steps
```bash
artemis update-db                                              # 1. Sync KEV/EPSS/Debian intel once
artemis scan -t http://127.0.0.1:3000 -o ./reports -n lab1     # 2. Scan target (HTML saved in ./reports/lab1.html)
xdg-open ./reports/lab1.html                                   # 3. Open the formal report
```

---

## 1. Prerequisites & Installation (Kali Linux)

### Requirements
- **OS:** Kali Linux (or any Debian/Ubuntu-based distribution).
- **Python:** 3.11 or newer.
- **Built-in Plugins & Optional Binaries:**
  - `passive-ct` (pure Python), `http-rules` (pure Python), `advisory-correlator` (pure Python; passive offline correlation against KEV, EPSS, and local advisories), `tls-adapter` (uses `testssl.sh`/`testssl` if present, with a built-in Python `ssl` fallback).
  - `nmap-discovery` (`nmap`), `web-fp` (`whatweb`, `wafw00f`), `nuclei` (`nuclei`), `auth-ssh` (`ssh`).
  - If an optional binary is missing, Artemis logs the check as `NOT_TESTED` instead of crashing.

### Installation
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis

# Global CLI install (recommended)
pipx install .
artemis -h

# Or virtual environment for development & tests
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Optional Environment Variables
```bash
export ARTEMIS_NVD_API_KEY="your-nvd-api-key"
export ARTEMIS_AUDIT_KEY="your-base64-fernet-key"

# Optional providers for AI defensive triage (local session only)
export GEMINI_API_KEY="your-gemini-api-key"
export ANTHROPIC_API_KEY="your-anthropic-api-key"
export DEEPSEEK_API_KEY="your-deepseek-api-key"
```

---

## 2. Profiles Comparative Table (`-p / --profile`)

Artemis includes six built-in YAML profiles in `src/artemis/profiles/` (overridable in `~/.config/artemis/profiles/<name>.yaml`):

| Profile | Active? | Nmap Timing | Max RPS | Concurrency | Jitter (s) | Phase Delay | Extra Behavior | What It Does / Best Use |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `passive` | No | `-T0` | 0.5 | 1 | 0.0–0.2 | 30.0s | Zero active probes | Passive OSINT (`crt.sh`/DNS) and report imports only; never touches target ports/HTTP. |
| `low-rate` | Yes | `-T2` | 2.0 | 2 | 0.2–0.6 | 10.0s | Standard UA | Slow, predictable active probing; safe for fragile production networks. |
| `standard` | Yes | `-T3` | 10.0 | 8 | 0.0–0.1 | 0.0s | Standard UA | Default balanced cadence for routine authorized vulnerability assessments. |
| `stealth-low` | Yes | `-T3` | 5.0 | 8 | 0.1–0.5 | 0.5s | `--randomize-hosts`, `--max-rate 50` | Near-normal pacing with mild jitter and randomized host order. |
| `stealth-mid` | Yes | `-T2` | 2.0 | 4 | 0.5–2.0 | 2.0s | `-D RND:3`, `--source-port 443`, `browser_common` UA, no redirects | Moderate pacing with decoys and browser-like User-Agent. |
| `stealth-high` | Yes | `-T1` | 0.5 | 2 | 2.0–8.0 | 5.0s | `-D RND:5`, `--source-port 53`, `--max-rate 5`, `browser_common` UA, no redirects | Very slow, low-density traffic with high jitter and decoys. |

---

## 3. Complete Command Reference (Syntax & What Each Command Does)

| Command | Exact Syntax | What It Does |
| :--- | :--- | :--- |
| **Root Help** | `artemis -h` | Displays capabilities, available commands, exit codes, and quick examples. |
| **Version** | `artemis -v` | Prints Artemis version and normalized data schema version. |
| **Scan** | `artemis scan -t <target> [OPTIONS]` | Runs discovery and vulnerability checks against authorized targets, correlates with local intel (`cve_cache`, KEV, EPSS, SSVC), saves to SQLite, and writes deliverables (with optional AI triage via `--ai-provider`). |
| **AI Triage** | `artemis ai-analyze <report.json> --provider <gemini\|claude\|deepseek> [OPTIONS]` | Runs defensive AI triage over an Artemis JSON report (redacting credentials/metadata before transmission) and writes a Markdown report with false-positive analysis, SSVC prioritization, and remediation steps. |
| **Import** | `artemis import --from <fmt> <file> [OPTIONS]` | Imports external reports (`nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif`, `greenbone`), normalizes them, optionally enriches (`--enrich`), and exports unified reports. |
| **Diff** | `artemis diff <baseline> <current> [-f console\|html\|json\|md] [-o file]` | Compares two scans (by DB `scan_id` or `.json` file) via `stable_hash` to list **New**, **Persistent**, and **Remediated** findings. |
| **Plugins List** | `artemis plugins list` | Lists all built-in, `entry_points`, and `~/.config/artemis/plugins/` plugins with category, safety level, and binary status. |
| **Plugins Info** | `artemis plugins info <name>` | Shows version, description, category, safety level, and required binaries for a specific plugin. |
| **Plugins Validate** | `artemis plugins validate` | Checks syntax of local drop-in Python plugins and custom YAML rules before scanning. |
| **Update DB** | `artemis update-db [--sources kev,epss,debian] [--debian-release bookworm]` | Downloads and caches CISA KEV, FIRST EPSS, and Debian Security Tracker locally. |
| **Export DB** | `artemis export-db <bundle.tar.gz>` | Packages `artemis.db` and generates a `.sha256` manifest for air-gapped transfer. |
| **Import DB** | `artemis import-db <bundle.tar.gz>` | Verifies `.sha256` integrity and imports an offline intelligence bundle. |
| **Purge** | `artemis purge [--older-than 30 \| --all]` | Deletes stored scan records older than `N` days (or all records with `--all`). |

---

## 4. Practical Command Examples

### A. Running Scans (`artemis scan`)

**1. Standard web & port scan (generates formal HTML + JSON):**
```bash
artemis scan -t http://127.0.0.1:3000 -p standard -f html,json -o ./reports
```

**2. Target specific ports and ranges with `--verbose` and `--reason`:**
```bash
artemis scan -t 192.168.56.10 --ports 22,80,443,8000-8100 --verbose --reason -o ./reports
```

**3. Scan top 1000 ports using SYN scan (`sudo`) and skip ICMP ping (`-Pn`):**
```bash
sudo .venv/bin/artemis scan -t 10.10.0.5 --top-ports 1000 --scan-type syn --skip-ping -o ./reports
```

**4. Route HTTP checks through Burp Suite / OWASP ZAP and allow self-signed certs (`-k`):**
```bash
artemis scan -t https://lab.local --proxy http://127.0.0.1:8080 -k -H "Authorization: Bearer test-token" -o ./reports
```

**5. Authenticated Debian/Ubuntu package check via SSH:**
```bash
artemis scan -t 192.168.56.10 --auth-ssh kali@192.168.56.10 --plugins auth-ssh -o ./reports
```

**6. Reusable YAML scan configuration (`-c / --scan-config`):**
Create `lab.yaml`:
```yaml
targets:
  - https://lab.local
exclude:
  - 10.0.0.99
profile: low-rate
ports: "80,443,8443"
verbose: true
reason: true
format: html,sarif,dojo
output_dir: ./reports
```
Run it:
```bash
artemis scan -c lab.yaml
```

**7. CI/CD mode (clean JSON to stdout + fail build on high/critical):**
```bash
artemis scan -t https://staging.local --json-stdout --fail-on high > report.json
```

---

### B. Importing External Reports (`artemis import`)

Consolidate reports from `nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif`, or `greenbone`:
```bash
artemis import --from nmap-xml scan.xml --enrich -f html,sarif,dojo -o ./reports
artemis import --from zap-json zap_report.json --vex verified.vex.json -f html -o ./reports
```

---

### C. Comparing Two Scans (`artemis diff`)

Compare baseline and post-remediation scans by JSON file path or DB `scan_id`:
```bash
# Terminal summary
artemis diff ./reports/ART-20261215-AAA111.json ./reports/ART-20261215-BBB222.json

# Formal HTML comparison report
artemis diff ./reports/ART-20261215-AAA111.json ./reports/ART-20261215-BBB222.json -f html -o ./diff.html
```

> **Can `artemis diff` merge a previous XML file with a new scan?**  
> **No.** `artemis diff` is strictly for **comparing** two scans over time (*New*, *Persistent*, and *Remediated* findings), not for merging assets and findings into a single unified report.  
> If you already have ports, versions, and OS in an Nmap XML file and want to skip that phase:
> 1. **Skip Nmap in `scan`:** `artemis scan -t https://target.com --exclude-plugins nmap-discovery,passive-ct -o ./reports`
> 2. **Import your XML separately:** `artemis import --from nmap-xml scan.xml --enrich -o ./reports`  
> *(Plain `.txt` files are not supported; use a structured format such as `nmap-xml`, `nuclei-jsonl`, `zap-json`, `burp-xml`, `sarif`, or `greenbone`.)*

---

### D. Managing & Installing Plugins (`artemis plugins`)

```bash
artemis plugins list
artemis plugins info nmap-discovery
artemis plugins validate
```

#### How to Install Plugins & Extensions

1. **Drop-in Python Plugins (No Packaging Required):**
   Copy any `.py` file containing a `PluginBase` subclass into `~/.config/artemis/plugins/` and validate it:
   ```bash
   mkdir -p ~/.config/artemis/plugins
   cp my_plugin.py ~/.config/artemis/plugins/
   artemis plugins validate
   artemis plugins list
   ```

2. **Packaged Python Plugins (`entry_points`):**
   Install third-party packages that expose the `artemis.plugins` entry point:
   ```bash
   # If Artemis was installed globally with pipx (package name is artemis-vuln):
   pipx inject artemis-vuln artemis-plugin-example

   # If running inside a virtual environment (.venv):
   .venv/bin/pip install artemis-plugin-example
   ```

3. **Templates, Rules, Advisories & Profiles (No Python Required):**
   - `~/.config/artemis/rules/*.yaml` — Custom declarative HTTP configuration rules.
   - `~/.config/artemis/nuclei-templates/*.yaml` — Custom Nuclei templates.
   - `~/.config/artemis/advisories/*.{json,yaml}` — Local offline security advisory catalogs (CVE, title, HTTPS URL, remediation) used by `advisory-correlator`.
   - `~/.config/artemis/profiles/*.yaml` — Custom profile overrides.

4. **External Kali Binaries Used by Built-in Adapters (Optional):**
   ```bash
   sudo apt update && sudo apt install -y nmap nuclei testssl.sh whatweb wafw00f
   ```

---

### E. Intelligence DB & Maintenance (`update-db`, `export-db`, `import-db`, `purge`)

```bash
# Automatic sync runs by default before commands; pass --no-update-db to skip (e.g. offline):
artemis --no-update-db scan -t http://127.0.0.1:3000 -o ./reports

# Manual sync of CISA KEV, FIRST EPSS, and Debian Security Tracker
artemis update-db
artemis update-db --sources kev,epss

# Offline air-gapped transfer
artemis export-db artemis-intel.tar.gz
artemis import-db artemis-intel.tar.gz

# Purge scans older than 30 days (or all scans)
artemis purge --older-than 30
artemis purge --all
```

---

### F. AI-Assisted Defensive Triage (`ai-analyze` & `--ai-provider`)

Artemis can send a sanitized, redacted version of a JSON report (with `operator` and `auth_id` stripped and tokens/credentials masked as `[REDACTED]`) to **Gemini**, **Claude**, or **DeepSeek** using credentials exported in the current terminal session only:

```bash
# 1. Analyze an existing JSON report with Claude, Gemini, or DeepSeek
export ANTHROPIC_API_KEY="sk-ant-..."
artemis ai-analyze ./reports/ART-20261215-AAA111.json --provider claude

export GEMINI_API_KEY="AIza..."
artemis ai-analyze ./reports/ART-20261215-AAA111.json --provider gemini --model gemini-2.0-flash -o ./reports/triage.md

# 2. Run defensive triage automatically at the end of a scan
export DEEPSEEK_API_KEY="sk-..."
artemis scan -t https://lab.local -p low-rate -f html,json -o ./reports -n lab \
  --ai-provider deepseek \
  --ai-prompt "Identify likely false positives from Debian backports and prioritize critical remediations"
```

---

### G. Passive Advisory & Threat-Intel Correlation (`advisory-correlator`)

The built-in `advisory-correlator` plugin performs strictly **read-only** correlation (zero network probes and zero exploit execution) of discovered CVEs and CPEs against:
- Active **CISA KEV** entries (`SSVC = Act`, `critical` severity).
- High **FIRST EPSS** probabilities (`EPSS >= 0.50`, `SSVC = Attend`).
- Custom offline catalogs in `~/.config/artemis/advisories/*.json` or `*.yaml`:

```yaml
advisories:
  - cve: CVE-2024-9999
    title: "Internal Gateway TLS Advisory"
    advisory_url: "https://security.example.org/advisories/2024-9999"
    remediation: "Upgrade internal-gateway to version 2.1.4 or newer."
```

When `--soc-annex` is enabled, it also emits defensive telemetry guidance (WAF/NIDS/SIEM rules to review for each affected asset).

---

## 5. Deliverables & Output Formats

Specify one or more formats with `-f / --format`:
- `html` *(default)*: Formal self-contained HTML report (`report_formal.html.j2`, strict CSP, `autoescape=True`, print-to-PDF ready).
- `json`: Full `ScanReport` JSON.
- `sarif`: SARIF 2.1.0 for GitHub/GitLab CI.
- `md`: Markdown summary.
- `ocsf` / `jsonl`: OCSF Vulnerability Finding JSONL (class 2002) for SIEM ingestion.
- `vex`: OpenVEX v0.2.0 JSON.
- `dojo`: DefectDojo Generic Findings Import JSON.
- `*.ai-analysis.md`: Companion defensive AI triage report generated via `artemis ai-analyze` or `--ai-provider`.

---

## 6. Tool Integrations & Exact Commands

Artemis integrates directly with standard Kali Linux security tools:

| External Tool | How to Run via Artemis | Notes |
| :--- | :--- | :--- |
| **Nmap** | `artemis scan -t 10.0.0.1 --ports 22,80,443 --nmap-scripts vuln --reason`<br>or `artemis import --from nmap-xml scan.xml` | `-sV` (service versions) is **always automatic**—do not pass `-sV` to Artemis. `--os-detect` and `--scan-type syn` require `sudo $(which artemis)`. |
| **Nuclei** | `artemis scan -t https://app.local --plugins nuclei`<br>or `artemis import --from nuclei-jsonl out.jsonl` | Automatically runs Nuclei templates (`cve,misconfig,exposure,panel,default-login,tech`) plus custom templates in `~/.config/artemis/nuclei-templates/`. |
| **testssl.sh** | `artemis scan -t https://app.local --plugins tls-adapter`<br>or `artemis import --from testssl-json tls.json` | Falls back to built-in Python `ssl` checks if `testssl.sh` is absent. |
| **WhatWeb & wafw00f** | `artemis scan -t https://app.local --plugins web-fp` | Requires `http://` or `https://` target URLs. |
| **OWASP ZAP** | `artemis scan -t https://app.local --proxy http://127.0.0.1:8080 -k`<br>or `artemis import --from zap-json zap.json` | Proxy routes Artemis HTTP checks through ZAP; `import` consolidates ZAP reports. |
| **Burp Suite** | `artemis scan -t https://app.local --proxy http://127.0.0.1:8080 -k`<br>or `artemis import --from burp-xml burp.xml` | Supports Burp XML export consolidation. |
| **Greenbone / OpenVAS** | `artemis import --from greenbone report.xml --enrich` | Normalizes OpenVAS/GVM XML into formal HTML/SARIF/DefectDojo. |
| **DefectDojo** | `artemis scan -t https://app.local -f html,dojo -o ./reports` | Exports Generic Findings Import JSON (`*.defectdojo.json`). |

---

## 7. Local Operation Log (`LocalAuditLog`)

`src/artemis/core/audit.py` provides a strictly local Fernet-encrypted operation log (`~/.local/share/artemis/audit/artemis.audit.enc`, `0600` file, `0700` dir) recording only `ts`, `level`, `module`, `msg`, and `dur_ms`—never operator identity, target IPs/domains, or findings.

---

## 8. Common Mistakes & Pentester FAQ

| Mistake | Why it fails | Correct usage |
| :--- | :--- | :--- |
| Passing a filename to `-o` (`-o ./ual/report.html`) | `-o` is `--output-dir` (a **folder**), not a filename. | Use `-o` for the folder and `-n` for the filename:<br>`artemis scan -t 10.0.0.1 -o ./ual -n report` |
| Using `-p` for ports (`-p 80,443`) | Unlike Nmap, `-p` in Artemis is `--profile`. | Use `--ports`:<br>`artemis scan -t 10.0.0.1 -p standard --ports 80,443` |
| Passing raw Nmap `-sV` flag | Artemis already runs `-sV` automatically inside `nmap-discovery`. | Omit `-sV`; use `--ports`, `--top-ports`, `--os-detect`, `--nmap-scripts`. |
| Running `--scan-type syn` or `--os-detect` without `sudo` | SYN (`-sS`) and OS (`-O`) scans require raw socket privileges. | Run with `sudo $(which artemis) scan ...` (or use default `connect`). |
| Copying `<SCAN_ID>` literally in `zsh` (`diff <ID1> <ID2>`) | `zsh` treats `<` and `>` as shell redirections. | Replace with real IDs or `.json` paths without `< >`:<br>`artemis diff ./reports/a.json ./reports/b.json -f html -o ./diff.html` |
| Global `artemis` misses new flags after `git pull` | `pipx` keeps an isolated copy until reinstalled. | Refresh the global binary after pulling:<br>`git pull origin main && pipx install --force .` |

### Frequently Asked Questions (First-Time Pentesters)

- **Where are reports saved if I omit `-o`?**  
  In `./artemis-reports/<scan_id>.<ext>` inside your current working directory.
- **Do I have to pass `http://` or `https://` in `-t`, or can I pass a bare IP/domain?**  
  Both work. If you pass a bare IP/domain (`-t 10.0.0.1`), `nmap-discovery` runs first and Artemis automatically derives `http(s)://` URLs from any open web ports it finds. Passing `-t https://10.0.0.1` directly ensures web/TLS plugins (`http-rules`, `tls-adapter`, `web-fp`, `nuclei`) run even if Nmap is skipped or timed out.
- **Why did my scan show `0 findings` or items in `Controls Not Tested`?**  
  Common causes: (1) a required Kali binary (`nmap`, `nuclei`, `whatweb`) is not installed (check `artemis plugins list`), (2) you used `-p passive` (which blocks all active probes), (3) `crt.sh` returned `404` for an internal/non-TLS host, or (4) a firewall tarpit (`tcpwrapped`) caused Nmap/Nuclei to hit the 300s timeout (in Stage 2, Artemis skips `tcpwrapped` ports for NSE scripts and preserves Stage 1 port/version results).
- **Why are CVEs/CVSS missing or slow to look up?**  
  Run `artemis update-db` first to populate KEV/EPSS/Debian locally, and set `ARTEMIS_NVD_API_KEY` to avoid NVD API 2.0 public rate limits (or pass `--no-nvd` for offline/cache-only correlation).
- **What is the difference between `advisory-correlator` and `ai-analyze`?**  
  `advisory-correlator` runs 100% locally/offline against KEV, EPSS, and `~/.config/artemis/advisories/*.yaml`. `ai-analyze` (or `--ai-provider`) sends a redacted JSON summary over HTTPS to Gemini, Claude, or DeepSeek using your session's API key.
