# Artemis — User Manual

> *Versión en español: [../es/USER_MANUAL.md](../es/USER_MANUAL.md)*

---

## 1. Prerequisites & Installation (Kali Linux)

### Requirements
- **OS:** Kali Linux (or any Debian/Ubuntu-based Linux distribution).
- **Python:** 3.11 or newer.
- **Recommended External Tools (optional; auto-detected by plugins):**
  - `nmap`, `nuclei`, `testssl.sh` (or `sslyze`), `whatweb`, `wafw00f`.
  - If an external tool is not installed, Artemis automatically logs the corresponding check as `NOT_TESTED` instead of crashing.

### Installation (once Phase 1 is built)
```bash
pipx install .
artemis -h
```

### Optional Environment Variables
```bash
export ARTEMIS_NVD_API_KEY="your-nvd-api-key"
```
> Never hardcode API keys in configuration files or command history.

---

## 2. Quick Start

1. **Inspect available commands:**
   ```bash
   artemis -h
   ```
2. **Verify discovered plugins and external binaries:**
   ```bash
   artemis plugins list
   artemis plugins validate
   ```
3. **Sync local vulnerability intelligence (Phase 2+):**
   ```bash
   artemis update-db
   ```
4. **Run your first assessment (generates the formal HTML report by default):**
   ```bash
   artemis scan -t 192.168.56.10 -p standard -o ./reports
   ```

---

## 3. Scope Control & Cadence Profiles

Artemis enforces a strict **NetworkGate** on every outbound connection:
- Only explicitly authorized targets (`-t` / `-T`) are contacted.
- Excluded targets (`-x`) are always blocked, even if a DNS record or HTTP redirect points to them.

### Profiles (`-p / --profile`)
| Profile | Behavior | Recommended Use |
| :--- | :--- | :--- |
| `passive` | Zero packets sent to the target (OSINT, `crt.sh`, passive DNS only). | Initial external discovery without touching target infrastructure. |
| `low-rate` | Low concurrency, strict requests-per-second cap, inter-phase delays. | Fragile production networks or low-noise SOC baseline comparisons. |
| `standard` | Balanced concurrency and strict timeouts. | Routine authorized vulnerability assessments. |

You can customize profiles by placing overrides in `~/.config/artemis/profiles/<name>.yaml`.

---

## 4. Deliverables & Output Formats

### Primary Deliverable: Formal HTML Report (`--format html`)
By default, `artemis scan` produces a self-contained **formal HTML report** (`report_formal.html.j2`):
- **100 % offline & zero JavaScript:** Protected by a strict Content Security Policy (`default-src 'none'`).
- **Executive & Technical sections:** TLP banner, executive summary cards, scope & exclusions, asset inventory, prioritized findings table + detailed evidence cards, explicit `NOT_TESTED` controls, traceability metadata, and an optional **SOC Observability Annex** (`--soc-annex`).
- **Exporting to PDF:** Open the HTML file in any browser and select **Print → Save as PDF** (dedicated light-theme print styles are built in).

### Multiple Formats in One Run
Combine any supported formats with `-f / --format`:
```bash
artemis scan -t https://lab.local -f html,sarif,json,md -o ./reports
```
For CI/CD pipelines, use `--json-stdout` and `--fail-on`:
```bash
artemis scan -t 10.10.0.5 --json-stdout --fail-on high > report.json
```

---

## 5. Adding Plugins & External Modules

Artemis supports four ways to extend detection without modifying core code:

1. **Drop-In Python Plugins:**
   Place any `.py` module implementing `PluginBase` inside `~/.config/artemis/plugins/`. Verify with `artemis plugins validate`.
2. **Packaged Python Plugins (`entry_points`):**
   Install third-party plugin packages into Artemis's environment:
   ```bash
   pipx inject artemis artemis-plugin-example
   ```
3. **Compatible Tool Templates & Scripts (No Python Required):**
   - **Nuclei YAML templates:** Drop custom `.yaml` templates into `~/.config/artemis/nuclei-templates/`.
   - **Nmap NSE scripts:** Drop safe `.nse` scripts into `~/.config/artemis/nse/` or select them with `--nmap-scripts`.
   - **Custom HTTP/Config YAML rules:** Add `.yaml` files to `~/.config/artemis/rules/`.
4. **Importing Results from Other Scanners:**
   Consolidate external outputs into Artemis's formal HTML report:
   ```bash
   artemis import --from nmap-xml scan.xml --enrich -f html,sarif -o ./reports
   artemis import --from zap-json zap_report.json -f html -o ./reports
   ```

> **Safety Gate:** Plugins classified as `intrusive` are skipped by default and only run if you explicitly pass `--allow-intrusive`.

---

## 6. Re-Testing (`diff`), False Positives (`VEX`) & Offline Mode

### Re-Test Comparison
Compare a baseline scan against a post-remediation scan using stable finding hashes:
```bash
artemis diff scan_2026_01 scan_2026_02 -f html -o ./diff-report.html
```

### Managing Confirmed False Positives (OpenVEX)
Pass an OpenVEX document (`--vex verified.vex.json`) during `scan` or `import` to mark verified non-affected findings as `not_affected` while preserving full auditability.

### Offline / Air-Gapped Operation
On a connected machine:
```bash
artemis update-db
artemis export-db artemis-intel-bundle.tar.gz
```
On the air-gapped Kali machine:
```bash
artemis import-db artemis-intel-bundle.tar.gz
```

### Data Retention & Cleanup
Remove stored scans and local logs older than 30 days:
```bash
artemis purge --older-than 30
```

---

## 7. Interpreting Report Indicators

- **Severity (`CVSS`) vs. Confidence (`HIGH` / `MEDIUM` / `LOW`):** Artemis never silently lowers severity when confidence is low. A `CRITICAL` finding with `LOW` confidence (e.g., version banner without Debian backport verification) is marked **`Verify`** so an analyst validates it manually.
- **`KEV`:** Listed in CISA's Known Exploited Vulnerabilities catalog (active exploitation observed in the wild).
- **`EPSS`:** Probability of exploitation within the next 30 days (highlighted when ≥ 10 %).
- **`SSVC`:** Explicit remediation priority (`Act`, `Attend`, `Track*`, `Track`).
- **`NOT_TESTED`:** Controls that could not be executed (timeout, missing tool, or unauthenticated run). Never interpret `NOT_TESTED` as "secure".
