# Artemis — Especificación del Comando `-h` / `--help`

> *English version: [../en/CLI_HELP.md](../en/CLI_HELP.md)*

Por diseño, la interfaz de línea de comandos de **Artemis** está en **inglés por defecto** (comandos, opciones y textos de ayuda `-h` / `--help`). A continuación se documenta la salida exacta de `-h` junto con la explicación en español de cada subcomando.

---

## 1. Comando raíz (`artemis -h`)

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

### Resumen de subcomandos en español
- **`scan`**: Ejecuta un análisis de vulnerabilidades sobre los objetivos autorizados y genera los entregables (HTML formal por defecto).
- **`import`**: Importa resultados de herramientas externas (Nmap, Nuclei, testssl, ZAP, Burp, SARIF, Greenbone) y los unifica en el reporte de Artemis.
- **`diff`**: Compara dos escaneos por hash estable para mostrar hallazgos nuevos, persistentes y remediados.
- **`plugins`**: Lista, inspecciona y valida plugins internos, paquetes *entry-point* y archivos locales *drop-in*.
- **`update-db` / `export-db` / `import-db`**: Sincroniza la inteligencia local (Debian/Ubuntu, NVD, OSV, KEV, EPSS) y permite moverla a entornos offline verificando su hash SHA-256.
- **`purge`**: Elimina de forma segura artefactos de escaneos antiguos según la política de retención.

---

## 2. Opciones de los subcomandos principales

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
- **`update-db`**: `--sources TEXT` (fuentes a actualizar), `--force` (descarga completa).
- **`export-db OUTPUT_BUNDLE`**: Exporta el paquete de inteligencia local + manifiesto SHA-256.
- **`import-db INPUT_BUNDLE`**: Verifica el hash SHA-256 e importa la base en entornos sin internet.
- **`purge`**: `--older-than DAYS` (por defecto 30 días) o `--all` para borrar todos los escaneos almacenados.
