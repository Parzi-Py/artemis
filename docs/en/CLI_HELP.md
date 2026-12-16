# Artemis — CLI `-h` / `--help` Reference

> *Versión en español: [../es/CLI_HELP.md](../es/CLI_HELP.md)*

Artemis defaults to **English** across all CLI commands, flags, and `-h` / `--help` outputs. This document reflects the exact commands and flags implemented in `src/artemis/cli.py`.

---

## 1. Root Command (`artemis -h`)

```text
Usage: artemis [OPTIONS] COMMAND [ARGS]...

  Artemis — Modular vulnerability assessment & consolidation platform for Kali Linux.

Options:
  -v, --version       Show Artemis version and schema version, then exit.
  -h, --help          Show this message and exit.

Commands:
  scan        Run a vulnerability assessment against authorized targets.
  ai-analyze  Run local-credentialed defensive AI triage over an Artemis JSON report.
  import      Import external scanner reports into Artemis and generate deliverables.
  diff        Compare two scans using stable finding hashes (new, persistent, remediated).
  plugins     List, inspect, or validate built-in and external plugins.
  update-db   Synchronize local vulnerability intelligence databases.
  export-db   Export local intelligence database bundle with SHA-256 manifest.
  import-db   Import an offline intelligence database bundle after verifying SHA-256.
  purge       Securely remove stored scan artifacts older than retention policy.

Exit Codes:
  0  Completed with no findings meeting or exceeding --fail-on threshold.
  1  Completed with findings meeting or exceeding --fail-on threshold.
  2  Configuration, scope, or runtime error.
```

---

## 2. `artemis scan -h`

Runs an assessment against authorized targets using selected plugins, enforces `NetworkGate` scope & rate limits, correlates results against local intelligence (`cve_cache`, KEV, EPSS, SSVC), persists the scan in SQLite, and generates deliverables.

### Target & Scope Options
- `-c, --scan-config PATH`: Load reusable scan options from a YAML file (CLI flags override file values).
- `-t, --target TEXT`: Target IP, CIDR, hostname, or URL (repeatable).
- `-T, --targets-file PATH`: File containing authorized targets (one per line; `#` comments ignored).
- `-x, --exclude TEXT`: Target IP, CIDR, or host to exclude (repeatable).
- `--window TEXT`: Authorized assessment window label shown in the report.

### Profile & Plugin Selection
- `-p, --profile TEXT`: Profile name (`passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid`, `stealth-high`) [default: `standard`].
- `--plugins TEXT`: Comma-separated list of plugins to run (e.g., `nmap-discovery,http-rules`).
- `--exclude-plugins TEXT`: Comma-separated list of plugins to skip (e.g., `passive-ct`).
- `--allow-intrusive`: Explicitly allow plugins marked as `intrusive` [default: `False`].

### Discovery, Nmap & Authenticated Options
- `--ports TEXT`: Specific ports or ranges for Nmap (e.g., `22,80,443,8000-8100`).
- `--top-ports INTEGER`: Number of top ports to scan when `--ports` is omitted [default: `100`].
- `--scan-type TEXT`: Nmap scan type: `connect` (`-sT`, no root) or `syn` (`-sS`, requires root) [default: `connect`].
- `--udp`: Include Nmap UDP discovery (`-sU`).
- `--os-detect`: Enable Nmap OS fingerprinting (`-O`).
- `--skip-ping`: Treat all hosts as online (`-Pn`, skips ICMP/host discovery).
- `--verbose`: Print per-plugin execution progress, Nmap `-v`, and `Controls Not Tested` table in console.
- `--reason`: Show port state reasons (Nmap `--reason`), finding evidence types, and skipped-check reasons.
- `--nmap-scripts TEXT`: Safe NSE scripts or categories passed to `nmap-discovery`.
- `--auth-ssh TEXT`: Enable authenticated Debian/Ubuntu package inventory via SSH (`user@host`).

### Network & HTTP Overrides
- `--timeout FLOAT`: Override profile HTTP timeout in seconds.
- `--concurrency INTEGER`: Override profile max concurrent requests.
- `--rps FLOAT`: Override profile requests per second.
- `--user-agent TEXT`: Custom HTTP `User-Agent` string.
- `-H, --header TEXT`: Custom HTTP header `'Name: Value'` (repeatable).
- `--proxy TEXT`: Route HTTP traffic through a proxy (e.g., `http://127.0.0.1:8080` for Burp/ZAP).
- `-k, --insecure`: Allow self-signed TLS certificates in HTTP checks.
- `--no-dns-resolve`: Skip DNS IP revalidation in `ScopeGuard`.
- `--no-nvd`: Skip live NVD 2.0 API lookup for discovered CPEs (use local cache only).

### Output, Filtering & CI Options
- `--min-severity [critical|high|medium|low|info]`: Filter out findings below this severity.
- `-f, --format TEXT`: Comma-separated output formats: `html`, `json`, `sarif`, `md`, `ocsf`, `jsonl`, `vex`, `dojo` [default: `html`].
- `-o, --output-dir PATH`: **Folder path (NOT a filename!)** where reports are saved [default: `./artemis-reports`]. Use `-n` to choose the filename.
- `-n, --name TEXT`: Custom base filename **without extension** (e.g., `-n audit-web` creates `audit-web.html`). Defaults to `scan_id`.
- `--title TEXT`: Custom report title [default: `Vulnerability Assessment Report`].
- `--tlp TEXT`: TLP label: `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT`, or `RED` [default: `AMBER`].
- `--soc-annex`: Include Section 7 (SOC Observability Annex) in the HTML report.
- `--vex PATH`: Apply an OpenVEX document to mark confirmed non-affected findings as `not_affected`.
- `--json-stdout`: Print clean JSON report to `stdout` (suppresses formatted console output).
- `--fail-on [critical|high|medium|low|info]`: Exit with code `1` if any finding meets or exceeds this severity.
- `--config PATH`: Custom configuration directory [default: `~/.config/artemis`].

### AI Defensive Triage (Local Credentials)
- `--ai-provider TEXT`: AI analysis provider: `gemini`, `claude`, or `deepseek` (reads `GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, or `DEEPSEEK_API_KEY`).
- `--ai-model TEXT`: Override default AI model name for `--ai-provider`.
- `--ai-prompt TEXT`: Custom prompt for defensive triage of the generated report.
- `--ai-output PATH`: Custom output path for AI triage Markdown [default: `<output-dir>/<name>.ai-analysis.md`].

---

## 3. `artemis import -h`

Imports external scanner outputs, normalizes them into Artemis `Asset` and `Finding` records, optionally enriches them with local CVE/KEV/EPSS/SSVC intelligence, and exports unified deliverables.

- `INPUT_FILE`: Path to the external report file.
- `--from TEXT` *(required)*: Source format: `nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif`, or `greenbone`.
- `-f, --format TEXT`: Comma-separated output formats (`html`, `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo`) [default: `html`].
- `-o, --output-dir PATH`: Output directory [default: `./artemis-reports`].
- `--enrich`: Correlate imported assets/CVEs against local `cve_cache`, KEV, EPSS, and SSVC.
- `--vex PATH`: Apply an OpenVEX document to mark non-affected findings.
- `--title TEXT`: Custom report title.

---

## 4. `artemis diff -h`

Compares two scans (by DB `scan_id` or JSON report file path) using `Finding.stable_hash` to classify **New**, **Persistent**, and **Remediated** findings.

- `BASELINE`: Baseline scan ID or JSON file path.
- `CURRENT`: Current scan ID or JSON file path.
- `-f, --format TEXT`: Output format: `console`, `html`, `json`, or `md` [default: `console`].
- `-o, --output PATH`: Write diff output to a specific file.

---

## 5. `artemis plugins -h`

Manages built-in plugins, Python `entry_points`, and `~/.config/artemis/` drop-ins.

- `artemis plugins list [--config PATH]`: List discovered plugins, category, safety level, origin, and external binary status.
- `artemis plugins info NAME [--config PATH]`: Display version, description, and required binaries for `NAME`.
- `artemis plugins validate [--config PATH]`: Validate drop-in Python plugins and custom YAML rules.

---

## 6. Database & Maintenance Commands

- `artemis update-db [--sources kev,epss,debian] [--debian-release bookworm]`: Downloads and caches CISA KEV, FIRST EPSS, and Debian Security Tracker data locally.
- `artemis export-db OUTPUT_BUNDLE`: Packages `artemis.db` into a `.tar.gz` archive with a companion `.sha256` manifest for offline transfer.
- `artemis import-db INPUT_BUNDLE`: Verifies the `.sha256` manifest and imports an offline database bundle.
- `artemis purge [--older-than 30] [--all]`: Deletes stored scan records from `artemis.db` older than `N` days (or all records with `--all`).

---

## 7. `artemis ai-analyze -h`

Runs defensive AI triage over an existing Artemis JSON report using local session credentials (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, or `DEEPSEEK_API_KEY`). Strips operator metadata (`operator`, `auth_id`) and redacts tokens/secrets before transmission.

- `REPORT`: Path to an Artemis JSON report file.
- `--provider TEXT` *(required)*: AI provider: `gemini`, `claude`, or `deepseek`.
- `--model TEXT`: Override default model name.
- `--prompt TEXT`: Defensive triage prompt (false-positive analysis, SSVC/KEV/EPSS prioritization, and remediation steps).
- `-o, --output PATH`: Output Markdown file path [default: `<report>.ai-analysis.md`].
