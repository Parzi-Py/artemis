# Artemis — CLI `-h` / `--help` Specification

> *Versión en español: [../es/CLI_HELP.md](../es/CLI_HELP.md)*

Artemis defaults to **English** across all CLI commands, flags, and `-h` / `--help` outputs. Below is the exact reference specification for `artemis -h` and every subcommand.

---

## 1. Root Command (`artemis -h`)

```text
Usage: artemis [OPTIONS] COMMAND [ARGS]...

  Artemis — Modular vulnerability assessment & consolidation platform for Kali Linux.

Options:
  -v, --version       Show Artemis version and schema version, then exit.
  -q, --quiet         Suppress console banners and non-essential output.
  --config PATH       Path to custom configuration directory [default: ~/.config/artemis].
  -h, --help          Show this message and exit.

Commands:
  scan        Run a vulnerability assessment against authorized targets.
  import      Import external scanner reports into Artemis and generate deliverables.
  diff        Compare two scans to identify new, persistent, and remediated findings.
  plugins     List, inspect, or validate built-in and external plugins.
  update-db   Synchronize local vulnerability intelligence databases.
  export-db   Export local intelligence database bundle with SHA-256 manifest.
  import-db   Import an offline intelligence database bundle after verifying hash.
  purge       Securely remove stored scan artifacts older than retention policy.

Exit Codes:
  0  Completed with no findings exceeding --fail-on threshold.
  1  Completed with findings meeting or exceeding --fail-on threshold.
  2  Configuration, scope, or runtime error.
```

---

## 2. Subcommand Help Specifications

### `artemis scan -h`
```text
Usage: artemis scan [OPTIONS]

  Run a vulnerability assessment against authorized targets.

Target & Scope Options:
  -t, --target TEXT          Target IP, CIDR, hostname, or URL (repeatable).
  -T, --targets-file PATH    File containing authorized targets (one per line).
  -x, --exclude TEXT         Target IP, CIDR, or host to exclude (repeatable).
  --window TEXT              Authorized assessment window label for the report.

Execution & Profile Options:
  -p, --profile TEXT         Cadence profile: passive | low-rate | standard [default: standard].
  --plugins TEXT             Comma-separated list of plugins to run [default: all safe].
  --allow-intrusive          Explicitly allow plugins marked as 'intrusive' [default: False].
  --nmap-scripts TEXT        Safe NSE scripts or categories to pass to nmap_adapter.
  --auth-ssh TEXT            Enable authenticated mode via SSH (user@host or SSH config alias).

Deliverable & CI Options:
  -f, --format TEXT          Output formats (comma-separated): html,json,jsonl,sarif,md,ocsf,vex
                             [default: html].
  -o, --output-dir PATH      Directory for generated deliverables [default: ./artemis-reports].
  --title TEXT               Custom report title [default: Vulnerability Assessment Report].
  --tlp TEXT                 TLP classification: CLEAR|GREEN|AMBER|AMBER+STRICT|RED [default: AMBER].
  --soc-annex                Include Section 7 (SOC Observability Annex) in the HTML report.
  --json-stdout              Print clean JSON report to stdout (disables console formatting).
  --fail-on TEXT             Return exit code 1 if findings >= severity (critical|high|medium|low).
  -h, --help                 Show this message and exit.
```

### `artemis import -h`
```text
Usage: artemis import [OPTIONS] INPUT_FILE

  Import external scanner reports into Artemis and generate deliverables.

Options:
  --from TEXT                Source format: nmap-xml | nuclei-jsonl | testssl-json |
                             zap-json | burp-xml | sarif | greenbone  [required].
  -f, --format TEXT          Output formats [default: html].
  -o, --output-dir PATH      Directory for generated deliverables [default: ./artemis-reports].
  --enrich                   Correlate imported findings with local intel DB (Debian/NVD/KEV/EPSS).
  --vex PATH                 Apply OpenVEX document to mark confirmed non-affected findings.
  -h, --help                 Show this message and exit.
```

### `artemis diff -h`
```text
Usage: artemis diff [OPTIONS] BASELINE_SCAN CURRENT_SCAN

  Compare two scans using stable finding hashes (new, persistent, remediated).

Options:
  -f, --format TEXT          Output format: console | html | json | md [default: console].
  -o, --output PATH          Write diff output to a file.
  -h, --help                 Show this message and exit.
```

### `artemis plugins -h`
```text
Usage: artemis plugins [OPTIONS] ACTION

  Manage built-in, entry-point, and drop-in plugins.

Actions:
  list       List all discovered plugins, safety level, and external binary status.
  info NAME  Show metadata, required binaries, and configuration schema for a plugin.
  validate   Validate all local plugins, YAML rules, and Nuclei/NSE drop-in directories.

Options:
  -h, --help Show this message and exit.
```

### `artemis update-db -h` / `export-db -h` / `import-db -h` / `purge -h`
```text
Usage: artemis update-db [OPTIONS]
  Synchronize local intelligence databases (Debian/Ubuntu, NVD 2.0, OSV, KEV, EPSS).
  Options:
    --sources TEXT   Comma-separated sources [default: all].
    --force          Force full refresh instead of incremental sync.
    -h, --help       Show this message and exit.

Usage: artemis export-db [OPTIONS] OUTPUT_BUNDLE
  Export local intelligence database archive and SHA-256 verification hash.

Usage: artemis import-db [OPTIONS] INPUT_BUNDLE
  Verify SHA-256 hash and import an offline intelligence database bundle.

Usage: artemis purge [OPTIONS]
  Securely delete stored scan records and logs older than the retention window.
  Options:
    --older-than DAYS  Delete scans older than N days [default: 30].
    --all              Delete all stored scan artifacts.
    -h, --help         Show this message and exit.
```
