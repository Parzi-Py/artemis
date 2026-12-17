# Artemis — Manual de Usuario

> *English version: [../en/USER_MANUAL.md](../en/USER_MANUAL.md)*

---

## 0. Qué hace Artemis y cómo fluye un escaneo (Empieza aquí)

Si es la primera vez que ves Artemis, piénsalo como un **orquestador, normalizador y correlacionador de inteligencia**, no como un reemplazo de Nmap o Nuclei:

1. **Control de alcance y cadencia (`NetworkGate`):** Valida cada IP/dominio/CIDR, descarta objetivos excluidos (`-x`) y aplica el perfil de velocidad/sigilo elegido (`-p`).
2. **Descubrimiento (`passive-ct`, `nmap-discovery`, `web-fp`):**
   - Ejecuta **Nmap `-sV` automáticamente** (no pases `-sV` en la CLI) para detectar puertos abiertos, versiones de servicio, CPEs y opcionalmente sistema operativo (`--os-detect`).
   - Deriva automáticamente URLs `http://` y `https://` de los puertos web descubiertos (además de las URLs explícitas en `-t`) para lanzar `web-fp`, `tls-adapter`, `http-rules` y `nuclei`.
3. **Inteligencia y priorización:** Cruza los CPEs, banners y paquetes Debian/Ubuntu detectados contra **NVD 2.0**, **CISA KEV**, **FIRST EPSS**, **Debian Security Tracker** y boletines locales offline (`advisory-correlator`), asignando acciones **SSVC** (`Act`, `Attend`, `Track*`, `Track`).
4. **Entregables unificados (+ triaje IA opcional):** Guarda el escaneo en una base SQLite local protegida (`0700`/`0600`) y genera un reporte HTML formal autocontenido (además de `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo` o `ai-analyze`).

### Tu primer escaneo en 3 pasos
```bash
artemis update-db                                              # 1. Sincroniza KEV/EPSS/Debian una vez
artemis scan -t http://127.0.0.1:3000 -o ./reports -n lab1     # 2. Escanea (guarda ./reports/lab1.html)
xdg-open ./reports/lab1.html                                   # 3. Abre el reporte formal
```

---

## 1. Requisitos e Instalación (Kali Linux)

### Requisitos
- **Sistema operativo:** Kali Linux (o cualquier distribución basada en Debian/Ubuntu).
- **Python:** 3.11 o superior.
- **Plugins integrados y binarios opcionales:**
  - `passive-ct` (Python puro), `http-rules` (Python puro), `advisory-correlator` (Python puro; correlación pasiva offline contra KEV, EPSS y boletines locales), `tls-adapter` (usa `testssl.sh`/`testssl` si está instalado, y si no, usa un fallback nativo con el módulo `ssl` de Python).
  - `nmap-discovery` (`nmap`), `web-fp` (`whatweb`, `wafw00f`), `nuclei` (`nuclei`), `auth-ssh` (`ssh`).
  - Si falta algún binario opcional, Artemis registra el control como `NOT_TESTED` sin detener el escaneo.

### Instalación
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis

# Instalación global como comando CLI (recomendado)
pipx install .
artemis -h

# O entorno virtual para desarrollo y pruebas
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Variables de entorno opcionales
```bash
export ARTEMIS_NVD_API_KEY="tu-api-key-de-nvd"
export ARTEMIS_AUDIT_KEY="tu-clave-fernet-base64"

# Proveedores opcionales para triaje defensivo con IA (solo sesión local)
export GEMINI_API_KEY="tu-api-key-de-gemini"
export ANTHROPIC_API_KEY="tu-api-key-de-anthropic"
export DEEPSEEK_API_KEY="tu-api-key-de-deepseek"
```

---

## 2. Tabla comparativa de perfiles (`-p / --profile`)

Artemis incluye seis perfiles YAML en `src/artemis/profiles/` (puedes sobrescribirlos o crear propios en `~/.config/artemis/profiles/<nombre>.yaml`):

| Perfil | ¿Activo? | Timing Nmap | Máx. RPS | Hilos | Jitter (s) | Pausa entre fases | Comportamiento adicional | Qué hace / Cuándo usarlo |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- | :--- |
| `passive` | No | `-T0` | 0.5 | 1 | 0.0–0.2 | 30.0s | Cero sondas activas | Solo descubrimiento pasivo (`crt.sh`/DNS) e importación de reportes; no toca puertos ni HTTP del objetivo. |
| `low-rate` | Sí | `-T2` | 2.0 | 2 | 0.2–0.6 | 10.0s | UA estándar | Sondeo activo lento y predecible; seguro para redes de producción sensibles. |
| `standard` | Sí | `-T3` | 10.0 | 8 | 0.0–0.1 | 0.0s | UA estándar | Cadencia equilibrada por defecto para evaluaciones autorizadas habituales. |
| `stealth-low` | Sí | `-T3` | 5.0 | 8 | 0.1–0.5 | 0.5s | `--randomize-hosts`, `--max-rate 50` | Ritmo casi normal con jitter ligero y orden aleatorio de hosts. |
| `stealth-mid` | Sí | `-T2` | 2.0 | 4 | 0.5–2.0 | 2.0s | `-D RND:3`, `--source-port 443`, UA `browser_common`, sin redirecciones | Ritmo moderado con decoys y User-Agent común de navegador. |
| `stealth-high` | Sí | `-T1` | 0.5 | 2 | 2.0–8.0 | 5.0s | `-D RND:5`, `--source-port 53`, `--max-rate 5`, UA `browser_common`, sin redirecciones | Tráfico muy lento y de baja densidad con jitter alto y decoys. |

---

## 3. Lista completa de comandos (sintaxis y qué hace cada uno)

| Comando | Sintaxis exacta | Qué hace |
| :--- | :--- | :--- |
| **Ayuda general** | `artemis -h` | Muestra capacidades, lista de comandos, códigos de salida y ejemplos rápidos. |
| **Versión** | `artemis -v` | Imprime la versión de Artemis y la versión del esquema de datos. |
| **Escanear** | `artemis scan -t <objetivo> [OPCIONES]` | Ejecuta descubrimiento y análisis sobre objetivos autorizados, correlaciona con inteligencia local (`cve_cache`, KEV, EPSS, SSVC), guarda en SQLite y genera entregables (con triaje IA opcional vía `--ai-provider`). |
| **Triaje con IA** | `artemis ai-analyze <reporte.json> --provider <gemini\|claude\|deepseek> [OPCIONES]` | Ejecuta triaje defensivo asistido por IA sobre un reporte JSON de Artemis (redacta credenciales/metadatos antes del envío) y genera un informe Markdown con análisis de falsos positivos, priorización SSVC y pasos de verificación/remediación. |
| **Importar** | `artemis import --from <formato> <archivo> [OPCIONES]` | Importa reportes externos (`nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif`, `greenbone`), los normaliza, opcionalmente enriquece (`--enrich`) y exporta reportes unificados. |
| **Comparar (Diff)** | `artemis diff <base> <actual> [-f console\|html\|json\|md] [-o archivo]` | Compara dos escaneos (por `scan_id` en BD o archivo `.json`) usando `stable_hash` para listar hallazgos **Nuevos**, **Persistentes** y **Remediados**. |
| **Listar plugins** | `artemis plugins list` | Lista todos los plugins integrados, `entry_points` y locales (`~/.config/artemis/plugins/`), mostrando categoría, seguridad y estado de binarios. |
| **Info de plugin** | `artemis plugins info <nombre>` | Muestra versión, descripción, categoría, nivel de seguridad y binarios requeridos de un plugin específico. |
| **Validar plugins** | `artemis plugins validate` | Verifica la sintaxis de plugins Python locales y reglas YAML personalizadas antes de escanear. |
| **Actualizar BD** | `artemis update-db [--sources kev,epss,debian] [--debian-release bookworm]` | Descarga y guarda localmente los catálogos de CISA KEV, FIRST EPSS y Debian Security Tracker. |
| **Exportar BD** | `artemis export-db <paquete.tar.gz>` | Empaqueta `artemis.db` y genera un archivo `.sha256` para llevar la inteligencia a equipos sin internet. |
| **Importar BD** | `artemis import-db <paquete.tar.gz>` | Verifica el hash `.sha256` e importa un paquete offline en la base local. |
| **Limpiar BD** | `artemis purge [--older-than 30 \| --all]` | Elimina registros de escaneos almacenados con más de `N` días (o todos con `--all`). |

---

## 4. Ejemplos prácticos de uso

### A. Ejecutar escaneos (`artemis scan`)

**1. Escaneo estándar web y de puertos (genera HTML formal + JSON):**
```bash
artemis scan -t http://127.0.0.1:3000 -p standard -f html,json -o ./reports
```

**2. Dirigir el escaneo a puertos específicos con `--verbose` y `--reason`:**
```bash
artemis scan -t 192.168.56.10 --ports 22,80,443,8000-8100 --verbose --reason -o ./reports
```

**3. Escanear los 1000 puertos principales con SYN scan (`sudo`) y sin ping (`-Pn`):**
```bash
sudo .venv/bin/artemis scan -t 10.10.0.5 --top-ports 1000 --scan-type syn --skip-ping -o ./reports
```

**4. Pasar tráfico HTTP por Burp Suite / OWASP ZAP y aceptar certificados autofirmados (`-k`):**
```bash
artemis scan -t https://lab.local --proxy http://127.0.0.1:8080 -k -H "Authorization: Bearer token-prueba" -o ./reports
```

**5. Auditoría autenticada de paquetes Debian/Ubuntu por SSH:**
```bash
artemis scan -t 192.168.56.10 --auth-ssh kali@192.168.56.10 --plugins auth-ssh -o ./reports
```

**6. Usar un archivo de configuración YAML reutilizable (`-c / --scan-config`):**
Crea `lab.yaml`:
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
Ejecútalo:
```bash
artemis scan -c lab.yaml
```

**7. Integración en CI/CD (JSON limpio por `stdout` y código de salida 1 si hay hallazgos altos/críticos):**
```bash
artemis scan -t https://staging.local --json-stdout --fail-on high > report.json
```

---

### B. Importar reportes externos (`artemis import`)

Unifica reportes de `nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif` o `greenbone`:
```bash
artemis import --from nmap-xml scan.xml --enrich -f html,sarif,dojo -o ./reports
artemis import --from zap-json zap_report.json --vex verified.vex.json -f html -o ./reports
```

---

### C. Comparar dos escaneos (`artemis diff`)

Compara un escaneo inicial contra un re-test posterior usando la ruta al `.json` o el `scan_id` guardado en la base local:
```bash
# Resumen en terminal
artemis diff ./reports/ART-20261215-AAA111.json ./reports/ART-20261215-BBB222.json

# Reporte HTML formal comparativo
artemis diff ./reports/ART-20261215-AAA111.json ./reports/ART-20261215-BBB222.json -f html -o ./diff.html
```

> **¿Se puede usar `artemis diff` para juntar un XML previo con un escaneo nuevo?**  
> **No.** `artemis diff` sirve únicamente para **comparar** dos escaneos a lo largo del tiempo (hallazgos *Nuevos*, *Persistentes* y *Remediados*), no para fusionar activos y hallazgos en un solo reporte unificado.  
> Si ya tienes puertos, versiones y SO en un XML de Nmap y quieres evitar repetir esa fase:
> 1. **Omite Nmap en `scan`:** `artemis scan -t https://objetivo.com --exclude-plugins nmap-discovery,passive-ct -o ./reports`
> 2. **Importa tu XML por separado:** `artemis import --from nmap-xml archivo.xml --enrich -o ./reports`  
> *(Los archivos `.txt` planos no son compatibles; debe ser un formato estructurado como `nmap-xml`, `nuclei-jsonl`, `zap-json`, `burp-xml`, `sarif` o `greenbone`.)*

---

### D. Gestionar e instalar plugins (`artemis plugins`)

```bash
artemis plugins list
artemis plugins info nmap-discovery
artemis plugins validate
```

#### Cómo instalar plugins y extensiones

1. **Plugins Python *drop-in* (sin empaquetar):**
   Copia cualquier archivo `.py` con una subclase de `PluginBase` dentro de `~/.config/artemis/plugins/` y valídalo:
   ```bash
   mkdir -p ~/.config/artemis/plugins
   cp mi_plugin.py ~/.config/artemis/plugins/
   artemis plugins validate
   artemis plugins list
   ```

2. **Plugins Python empaquetados (`entry_points`):**
   Instala paquetes externos que declaren el grupo `artemis.plugins`:
   ```bash
   # Si instalaste Artemis de forma global con pipx (el paquete se llama artemis-vuln):
   pipx inject artemis-vuln artemis-plugin-ejemplo

   # Si usas el entorno virtual (.venv):
   .venv/bin/pip install artemis-plugin-ejemplo
   ```

3. **Plantillas, reglas, boletines y perfiles (sin escribir Python):**
   - `~/.config/artemis/rules/*.yaml` — Reglas YAML declarativas de configuración HTTP.
   - `~/.config/artemis/nuclei-templates/*.yaml` — Plantillas YAML personalizadas de Nuclei.
   - `~/.config/artemis/advisories/*.{json,yaml}` — Catálogos locales offline de boletines de seguridad (CVE, título, URL HTTPS, remediación) usados por `advisory-correlator`.
   - `~/.config/artemis/profiles/*.yaml` — Perfiles YAML personalizados.

4. **Binarios externos en Kali usados por los adaptadores (opcionales):**
   ```bash
   sudo apt update && sudo apt install -y nmap nuclei testssl.sh whatweb wafw00f
   ```

---

### E. Base de inteligencia y mantenimiento (`update-db`, `export-db`, `import-db`, `purge`)

```bash
# La sincronización se ejecuta automáticamente por defecto antes de cada comando; usa --no-update-db para omitirla (ej. offline):
artemis --no-update-db scan -t http://127.0.0.1:3000 -o ./reports

# Sincronización manual de CISA KEV, FIRST EPSS y Debian Security Tracker
artemis update-db
artemis update-db --sources kev,epss

# Transferencia a equipos sin internet (con verificación SHA-256)
artemis export-db artemis-intel.tar.gz
artemis import-db artemis-intel.tar.gz

# Limpiar escaneos antiguos de la base de datos local
artemis purge --older-than 30
artemis purge --all
```

---

### F. Triaje defensivo asistido por IA (`ai-analyze` y `--ai-provider`)

Artemis puede enviar una versión saneada y redactada del reporte JSON (sin `operator`, sin `auth_id` y con tokens/credenciales enmascarados como `[REDACTED]`) a **Gemini**, **Claude** o **DeepSeek** usando credenciales exportadas únicamente en la sesión actual de terminal:

```bash
# 1. Analizar un reporte JSON existente con Claude, Gemini o DeepSeek
export ANTHROPIC_API_KEY="sk-ant-..."
artemis ai-analyze ./reports/ART-20261215-AAA111.json --provider claude

export GEMINI_API_KEY="AIza..."
artemis ai-analyze ./reports/ART-20261215-AAA111.json --provider gemini --model gemini-2.0-flash -o ./reports/triaje.md

# 2. Integrar el triaje defensivo directamente al finalizar un escaneo
export DEEPSEEK_API_KEY="sk-..."
artemis scan -t https://lab.local -p low-rate -f html,json -o ./reports -n lab \
  --ai-provider deepseek \
  --ai-prompt "Identifica posibles falsos positivos por backports de Debian y prioriza remediaciones críticas"
```

---

### G. Correlación pasiva de boletines e inteligencia (`advisory-correlator`)

El plugin integrado `advisory-correlator` cruza en modo estrictamente de **solo lectura** (cero sondas de red y cero ejecución de exploits) los CVEs y CPEs descubiertos durante el escaneo contra:
- Entradas activas de **CISA KEV** (`SSVC = Act`, severidad `critical`).
- Probabilidades altas de **FIRST EPSS** (`EPSS >= 0.50`, `SSVC = Attend`).
- Catálogos offline personalizados en `~/.config/artemis/advisories/*.json` o `*.yaml`:

```yaml
advisories:
  - cve: CVE-2024-9999
    title: "Boletín interno Gateway TLS"
    advisory_url: "https://security.ejemplo.org/advisories/2024-9999"
    remediation: "Actualizar paquete internal-gateway a la versión 2.1.4 o superior."
```

Además, cuando se habilita `--soc-annex`, añade recomendaciones de telemetría defensiva (reglas WAF/NIDS/SIEM a revisar para cada activo afectado).

---

## 5. Entregables y formatos de salida

Indica uno o varios formatos con `-f / --format`:
- `html` *(por defecto)*: Reporte HTML formal autocontenido (`report_formal.html.j2`, CSP estricta, `autoescape=True`, listo para imprimir a PDF).
- `json`: Reporte completo `ScanReport` en JSON.
- `sarif`: Estándar SARIF 2.1.0 para GitHub/GitLab CI.
- `md`: Resumen en Markdown.
- `ocsf` / `jsonl`: Eventos OCSF *Vulnerability Finding* (clase 2002) para ingesta en SIEMs.
- `vex`: Documento OpenVEX v0.2.0.
- `dojo`: Formato JSON *Generic Findings Import* para DefectDojo.
- `*.ai-analysis.md`: Informe complementario de triaje defensivo generado cuando se usa `artemis ai-analyze` o `--ai-provider`.

---

## 6. Integraciones con otras herramientas y sus comandos

Artemis se integra directamente con las herramientas estándar de Kali Linux:

| Herramienta | Comando en Artemis | Notas importantes |
| :--- | :--- | :--- |
| **Nmap** | `artemis scan -t 10.0.0.1 --ports 22,80,443 --nmap-scripts vuln --reason`<br>o `artemis import --from nmap-xml scan.xml` | `-sV` (versiones) **siempre es automático**—no pases `-sV` en la CLI. `--os-detect` y `--scan-type syn` requieren `sudo $(which artemis)`. |
| **Nuclei** | `artemis scan -t https://app.local --plugins nuclei`<br>o `artemis import --from nuclei-jsonl out.jsonl` | Ejecuta automáticamente plantillas de Nuclei (`cve,misconfig,exposure,panel,default-login,tech`) y plantillas propias en `~/.config/artemis/nuclei-templates/`. |
| **testssl.sh** | `artemis scan -t https://app.local --plugins tls-adapter`<br>o `artemis import --from testssl-json tls.json` | Si falta `testssl.sh`, usa automáticamente el fallback nativo en Python `ssl`. |
| **WhatWeb y wafw00f** | `artemis scan -t https://app.local --plugins web-fp` | Requiere URLs con `http://` o `https://`. |
| **OWASP ZAP** | `artemis scan -t https://app.local --proxy http://127.0.0.1:8080 -k`<br>o `artemis import --from zap-json zap.json` | `--proxy` envía el tráfico HTTP por ZAP; `import` unifica sus reportes. |
| **Burp Suite** | `artemis scan -t https://app.local --proxy http://127.0.0.1:8080 -k`<br>o `artemis import --from burp-xml burp.xml` | Soporta exportación XML de Burp Suite. |
| **Greenbone / OpenVAS** | `artemis import --from greenbone report.xml --enrich` | Normaliza XML de OpenVAS/GVM hacia HTML formal, SARIF o DefectDojo. |
| **DefectDojo** | `artemis scan -t https://app.local -f html,dojo -o ./reports` | Exporta JSON *Generic Findings Import* (`*.defectdojo.json`). |

---

## 7. Registro de operaciones local (`LocalAuditLog`)

`src/artemis/core/audit.py` mantiene un registro operativo estrictamente local y cifrado con Fernet (`~/.local/share/artemis/audit/artemis.audit.enc`, archivo `0600`, directorio `0700`) que solo guarda `ts`, `level`, `module`, `msg` y `dur_ms`, sin identidad del operador, IPs objetivo ni hallazgos.

---

## 8. Errores comunes y preguntas frecuentes (FAQ)

| Error común | Por qué falla | Forma correcta |
| :--- | :--- | :--- |
| Pasar un archivo en `-o` (`-o ./ual/escaneo.html`) | `-o` es `--output-dir` (una **carpeta**), no un archivo. | Usa `-o` para la carpeta y `-n` para el nombre:<br>`artemis scan -t 10.0.0.1 -o ./ual -n escaneo` |
| Usar `-p` para puertos (`-p 80,443`) | En Artemis, `-p` es `--profile` (perfil), no puertos. | Usa `--ports`:<br>`artemis scan -t 10.0.0.1 -p standard --ports 80,443` |
| Pasar la bandera `-sV` de Nmap | Artemis ya ejecuta `-sV` automáticamente dentro de `nmap-discovery`. | Omite `-sV`; usa `--ports`, `--top-ports`, `--os-detect`, `--nmap-scripts`. |
| Usar `--scan-type syn` u `--os-detect` sin `sudo` | El escaneo SYN (`-sS`) y el de SO (`-O`) requieren privilegios de root. | Ejecuta con `sudo $(which artemis) scan ...` (o usa `connect` por defecto). |
| Copiar `<SCAN_ID>` literal en `zsh` (`diff <ID1> <ID2>`) | `zsh` interpreta `<` y `>` como redirección de archivos. | Pon los IDs o rutas `.json` reales sin `< >`:<br>`artemis diff ./reports/a.json ./reports/b.json -f html -o ./diff.html` |
| `artemis` global no tiene las opciones nuevas tras `git pull` | `pipx` conserva una copia aislada hasta que se reinstala. | Actualiza el binario global tras hacer `pull`:<br>`git pull origin main && pipx install --force .` |

### Preguntas frecuentes de pentesters (primer uso)

- **¿Dónde se guardan los reportes si no pongo `-o`?**  
  En `./artemis-reports/<scan_id>.<ext>` dentro de tu directorio actual.
- **¿Tengo que pasar `http://` o `https://` en `-t`, o basta con la IP/dominio?**  
  Ambas formas funcionan. Si pasas solo una IP o dominio (`-t 10.0.0.1`), `nmap-discovery` corre primero y Artemis deriva automáticamente URLs `http(s)://` de los puertos web abiertos que encuentre. Pasar `-t https://10.0.0.1` directamente asegura que los plugins web/TLS (`http-rules`, `tls-adapter`, `web-fp`, `nuclei`) se ejecuten incluso si omites Nmap o si Nmap agota el tiempo.
- **¿Por qué mi escaneo muestra `0 findings` o elementos en `Controls Not Tested`?**  
  Causas habituales: (1) falta un binario en Kali (`nmap`, `nuclei`, `whatweb` — revisa con `artemis plugins list`), (2) usaste `-p passive` (que bloquea sondas activas), (3) `crt.sh` devolvió `404` para un host interno o sin TLS, o (4) un firewall con *tarpit* (`tcpwrapped`) hizo que Nmap/Nuclei alcanzaran el timeout de 300s (en la etapa 2, Artemis omite puertos `tcpwrapped` en scripts NSE y conserva los puertos/versiones de la etapa 1).
- **¿Por qué faltan CVEs/CVSS o tarda la consulta?**  
  Ejecuta `artemis update-db` primero para tener KEV/EPSS/Debian en local y define `ARTEMIS_NVD_API_KEY` para evitar los límites de tasa públicos de NVD API 2.0 (o usa `--no-nvd` para trabajar solo con caché local).
- **¿Cuál es la diferencia entre `advisory-correlator` y `ai-analyze`?**  
  `advisory-correlator` trabaja 100% en local/offline contra KEV, EPSS y `~/.config/artemis/advisories/*.yaml`. `ai-analyze` (o `--ai-provider`) envía un resumen JSON redactado por HTTPS a Gemini, Claude o DeepSeek usando la clave de tu sesión actual.
