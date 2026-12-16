# Artemis — Arquitectura de Software y Sistema de Plugins

> *English version: [../en/ARCHITECTURE.md](../en/ARCHITECTURE.md)*

## 1. Principios de Diseño

1. **Detección sobre explotación:** Artemis identifica, valida, correlaciona y prioriza vulnerabilidades sin ejecutar exploits destructivos. Exploit-DB se utiliza únicamente como referencia offline.
2. **Alineación con estándares:** Metodología y reportes alineados con **NIST SP 800-115**, **PTES**, **OWASP WSTG**, **CVSS v4.0/v3.1**, **SSVC**, **SARIF 2.1.0** y **OpenVEX**.
3. **Compuerta única de salida de red:** Todo tráfico saliente pasa obligatoriamente por `NetworkGate` para hacer cumplir el alcance, revalidar IPs en DNS/redirecciones y aplicar perfiles de cadencia (`passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid`, `stealth-high`).
4. **Transparencia de cobertura:** Todo control que no se pudo ejecutar o confirmar queda registrado explícitamente como `NOT_TESTED` o `INCONCLUSIVE`; nunca se omite en silencio.
5. **Seguridad de la propia herramienta:** Prohibición de `shell=True`, validación estricta con `ipaddress`/`idna`, Jinja2 con `autoescape=True`, enlaces HTTPS únicamente, limpieza de secuencias ANSI, redacción de secretos y almacenamiento local protegido (`0700`/`0600`).
6. **Herramienta en inglés por defecto:** Todos los comandos CLI, banderas, salidas `-h` y registros se muestran en inglés de forma predeterminada.

---

## 2. Arquitectura General del Sistema

```mermaid
flowchart TD
    A["CLI (artemis) + Perfiles YAML (passive / low-rate / standard / stealth-low / stealth-mid / stealth-high)"] --> B["NetworkGate (Scope Guard + Validación DNS/Redirect + Rate Limiter)"]
    B --> C["Plugin Manager (entry_points + ~/.config/artemis/plugins/)"]
    C --> C1["Descubrimiento: crt.sh, DNS, Nmap (-oX), whatweb/wafw00f"]
    C --> C2["Analizadores: Nuclei (-jsonl), testssl/ssl, Reglas YAML, Auth SSH, Advisory Correlator"]
    C --> C3["Importadores: Nmap XML, Nuclei JSONL, ZAP, Burp, SARIF, Greenbone"]
    C1 & C2 & C3 --> D["Normalizador (Asset / Finding / NotTested + schema_version)"]
    D --> E["Motor de Inteligencia Local (SQLite)"]
    E --> E1["Trackers Debian/Ubuntu + Semántica de Versiones dpkg"]
    E --> E2["NVD 2.0 + CVE List V5 + OSV.dev + CISA KEV + FIRST EPSS + Boletines Offline"]
    E1 & E2 --> F["Motor de Decisión (SSVC) + Confianza + OpenVEX"]
    F --> G["Almacenamiento Protegido (BD Local + Redacción + Hash Diff)"]
    G --> H["Exportadores: HTML Formal (Principal), JSON, SARIF 2.1.0, MD, OCSF, VEX, DefectDojo"]
    G --> I["Triaje Defensivo IA Opcional (AIClient: Gemini / Claude / DeepSeek con redacción previa)"]
```

---

## 3. Arquitectura Extensible de Plugins y Compatibilidad

Artemis emplea un **modelo de extensibilidad en 3 niveles** para sumar nuevos controles o conectar herramientas ya existentes en Kali con mínimo esfuerzo.

### Nivel 1 — Plugins en Python (`PluginBase`)
Descubrimiento automático desde dos fuentes:
1. **Entry Points estándar de Python:** Paquetes externos que declaren `[project.entry-points."artemis.plugins"]` en `pyproject.toml` (instalables con `pip` o `pipx inject artemis-vuln <paquete>`).
2. **Carpeta local *drop-in*:** Archivos Python independientes ubicados en `~/.config/artemis/plugins/`.

**Contrato mínimo de un plugin:**
- `name`: Identificador único (ej. `nmap-discovery`, `http-headers`).
- `version`: Versión semántica.
- `category`: `discovery` | `analyzer` | `importer` | `exporter`.
- `safety`: `safe` (por defecto) | `intrusive` (requiere flag explícito `--allow-intrusive`).
- `requires_binaries`: Binarios externos verificados antes de ejecutar (ej. `["nmap"]`).
- `run(context) -> PluginResult`: Devuelve registros normalizados `Asset`, `Finding` y `NotTested`.

### Nivel 2 — Compatibilidad nativa con ecosistemas externos (sin escribir Python)

| Ecosistema | Mecanismo de integración | Ruta *drop-in* / Bandera |
| :--- | :--- | :--- |
| **Plantillas YAML de Nuclei** | Ejecutadas vía `nuclei_adapter` (`-jsonl`), excluyendo etiquetas intrusivas por defecto. | `~/.config/artemis/nuclei-templates/` |
| **Scripts NSE de Nmap** | Ejecutados vía `nmap_adapter` (`-oX`) con lista blanca de categorías seguras. | `~/.config/artemis/nse/` o `--nmap-scripts` |
| **Reglas YAML de configuración** | Motor declarativo propio para cabeceras HTTP, cookies y políticas internas. | `~/.config/artemis/rules/*.yaml` |
| **Catálogos offline de boletines** | Correlación pasiva de solo lectura (`advisory-correlator`) contra CVEs/CPEs detectados, KEV y umbrales EPSS sin tráfico activo ni ejecución de exploits. | `~/.config/artemis/advisories/*.{json,yaml}` |
| **Reportes de escáneres externos** | Plugins importadores para Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0 y Greenbone (`python-gvm`). | `artemis import --from <formato> <archivo>` |

### Nivel 3 — Ciclo de vida y validación de plugins
- `artemis plugins list`: Lista plugins instalados, origen (`builtin`, `entrypoint`, `drop-in`), nivel de seguridad y disponibilidad de binarios en el sistema.
- `artemis plugins validate`: Valida la sintaxis de reglas YAML y el contrato de los plugins antes de iniciar un escaneo.

---

## 4. Modelo de Datos Normalizado

Todos los plugins emiten registros tipados (con `schema_version` para compatibilidad futura):

- **`Asset`:** `id`, `name`, `address`, `os`, `services[]`, `cpe[]`, `technologies[]`, `waf_detected`.
- **`Finding`:**
  - Identidad: `id`, `stable_hash` (hash de `activo + check/CVE + puerto/ruta` para `diff`), `schema_version`, `source_plugin`.
  - Riesgo y triaje: `severity` (`critical|high|medium|low|info`), `priority` (entero), `status` (`confirmed|verify|not_affected`), `confidence` (`HIGH|MEDIUM|LOW`), `ssvc_action` (`Act|Attend|Track*|Track`).
  - Contexto técnico: `asset`, `location`, `cvss` (`version`, `score`, `vector`), `epss`, `kev`, `cve[]`, `cwe[]`, `evidence_type`, `evidence` (redactada), `description`, `remediation`, `references[]` (solo HTTPS).
- **`NotTested`:** `check`, `asset`, `reason` (ej. timeout, binario faltante, modo no autenticado).

---

## 5. Inteligencia de Vulnerabilidades y Priorización

| Fuente | Rol principal | Notas |
| :--- | :--- | :--- |
| **Debian / Ubuntu Security Tracker** | Fuente de verdad para *backports* en paquetes Linux | Prevalece sobre banners/NVD en paquetes de distro; usa `python-debian` / `dpkg --compare-versions`. |
| **NVD API 2.0** | Puntuaciones CVSS, mapeo CPE y descripciones | API key por variable de entorno (`ARTEMIS_NVD_API_KEY`); ausencia de CVSS ≠ ausencia de riesgo. |
| **CVE List V5** | Metadatos canónicos CVE | Respaldo y enriquecimiento oficial. |
| **OSV.dev** | Vulnerabilidades en paquetes por ecosistema | Consultas por lotes (`querybatch`). |
| **CISA KEV** | Explotación activa confirmada | Caché condicional local y cruce en `advisory-correlator` (`SSVC = Act`). |
| **FIRST EPSS** | Probabilidad de explotación a 30 días | Combinado con CVSS y KEV en SSVC y alerta de umbral alto (`EPSS >= 0.50`) en `advisory-correlator`. |
| **Boletines Offline / Referencias** | Solo correlación pasiva de metadatos | Cruce de solo lectura (`src/artemis/plugins/exploit_adapter.py` → `AdvisoryCorrelatorPlugin`) con referencias HTTPS y guía de observabilidad SOC; sin conexión RPC ni ejecución de exploits. |

**Separación entre severidad y confianza:** Un hallazgo con confianza baja (ej. detectado solo por banner sin confirmar *backports*) se marca como `verify` para revisión manual; nunca se rebaja silenciosamente.

---

## 6. Registro de Operaciones Local

Artemis mantiene un registro de operaciones **estrictamente local y cifrado** (`~/.local/share/artemis/audit/artemis.audit.enc`, permisos `0600`, directorio `0700`) implementado en `src/artemis/core/audit.py` (`LocalAuditLog`).

- **Qué registra:** marca de tiempo, nivel, nombre del módulo, mensaje de depuración y duración de la operación.
- **Qué NO registra:** identidad del operador, ID de autorización, IP/dominio objetivo, hallazgos ni resultados de escaneo.
- **Qué NO hace:** no se emite a la red, no se incluye en reportes y no se encadena con hash para atribución.
- **Clave de cifrado:** se obtiene de `ARTEMIS_AUDIT_KEY` o de un archivo local `audit.key` (`0600`), nunca desde archivos de configuración YAML.

---

## 7. Triaje Defensivo Asistido por IA (`AIClient`)

El módulo `src/artemis/core/ai_client.py` implementa un cliente unificado (`AIClient`) para asistir en el triaje defensivo posterior al escaneo (`artemis ai-analyze` o `--ai-provider` en `artemis scan`), compatible con **Google Gemini**, **Anthropic Claude** y **DeepSeek**:

- **Credenciales estrictamente locales:** Las claves API se leen exclusivamente de variables de entorno de la sesión (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY`, `DEEPSEEK_API_KEY`). Nunca se almacenan en SQLite, archivos YAML ni registros locales.
- **Protección de claves en tránsito y errores:** Todas las peticiones viajan por HTTPS con verificación TLS obligatoria y envían la clave únicamente en cabeceras HTTP (`x-goog-api-key`, `x-api-key` o `Authorization: Bearer`), nunca en parámetros de URL. Los errores HTTP se sanean antes de mostrarse en consola para impedir fugas accidentales de credenciales.
- **Saneamiento y redacción previa del reporte:** Antes de serializar el `ScanReport`, `AIClient._sanitize_report` elimina metadatos de atribución (`operator`, `auth_id`) y aplica `redact_text` (`src/artemis/storage/redaction.py`) para enmascarar tokens Bearer/Basic, cookies y claves que pudieran existir en evidencias importadas.
- **Enfoque estrictamente defensivo:** El prompt estructurado solicita análisis de falsos positivos (considerando *backports* de distribución y nivel de confianza), priorización alineada con SSVC/KEV/EPSS, pasos de verificación manual no destructiva, remediaciones concretas y advertencias sobre controles `NOT_TESTED` o `VERIFY`.

---

## 8. Ciclo de Ejecución Paso a Paso (`artemis scan`)

Cuando un operador ejecuta `artemis scan`, el flujo sigue un pipeline determinista de 7 pasos:

1. **Carga de configuración y perfil:** Combina el archivo opcional `-c <yaml>` con las banderas CLI y carga el perfil de cadencia/sigilo (`passive`, `low-rate`, `standard`, `stealth-*`).
2. **Inicialización de alcance (`ScopeGuard` + `NetworkGate`):** Valida objetivos y exclusiones (`-x`), aplica revalidación de IP en DNS/redirecciones y configura límites de tasa.
3. **Selección de plugins:** `PluginManager` filtra plugins integrados, `entry_points` y *drop-in* según `--plugins`, `--exclude-plugins`, `--allow-intrusive`, binarios disponibles y reglas del perfil activo/pasivo.
4. **Descubrimiento y derivación de URLs:** `passive-ct` y `nmap-discovery` (etapa 1: puertos/versiones/CPE/SO; etapa 2: scripts NSE seguros omitiendo `tcpwrapped`) pueblan `ScanContext.discovered_assets`. `collect_web_urls()` deriva automáticamente URLs `http(s)://` de los puertos web abiertos para ejecutar `web-fp`, `tls-adapter`, `http-rules` y `nuclei`.
5. **Fusión de activos y correlación de inteligencia:** `_merge_asset()` combina atributos sin sobrescribir SO/servicios/CPEs. Los CPEs y versiones detectadas se correlacionan contra `cve_cache` / NVD API 2.0 (salvo `--no-nvd`), CISA KEV, FIRST EPSS, *backports* de Debian y `advisory-correlator`.
6. **Priorización, redacción y almacenamiento:** `ssvc.py` asigna `Act`/`Attend`/`Track*`/`Track`, `redaction.py` enmascara secretos, `db.py` guarda el escaneo (`0700`/`0600`) y `LocalAuditLog` registra eventos mínimos no atribuibles.
7. **Entregables y triaje IA opcional:** Genera los formatos solicitados (`html` por defecto, `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo`) y opcionalmente ejecuta el triaje defensivo con `AIClient` (`--ai-provider`).

---

## 9. Arquitectura de Entregables

- **Entregable principal (`html`):** Reporte HTML formal de estética ejecutiva (`report_formal.html.j2`) con títulos serif, cuerpo sans-serif tabular, navegación e insignias rectangulares sobrias, CSP estricta (`default-src 'none'; style-src 'unsafe-inline'`), `autoescape=True`, enlaces estrictamente HTTPS, soporte de impresión PDF (`@media print`) y **Anexo opcional de Observabilidad SOC**. También incluye plantilla formal para comparativas `diff` (`diff_formal.html.j2`).
- **Entregables secundarios:** `json`, `jsonl`, `sarif` (2.1.0), `md`, `ocsf`, `vex` (OpenVEX), `dojo` (DefectDojo Generic Findings JSON) seleccionables mediante `--format html,sarif,dojo`, además de `*.ai-analysis.md` para el informe opcional de triaje defensivo con IA.

---

## 10. Estructura de Directorios

```text
artemis/
├── pyproject.toml
├── README.md / README.es.md
├── docs/
│   ├── en/                         # Documentación en inglés
│   └── es/                         # Documentación en español
├── tests/                          # pytest, hypothesis (alcance/IPv6/IDN), vcrpy
└── src/artemis/
    ├── cli.py                      # Punto de entrada CLI en inglés (`artemis`)
    ├── models.py                   # Modelos Pydantic
    ├── network_gate.py             # ScopeGuard + validación DNS/redirecciones + rate limiter
    ├── plugin_manager.py           # Cargador de plugins entry_points y drop-in
    ├── core/                       # LocalAuditLog cifrado (audit.py) + cliente IA (ai_client.py)
    ├── profiles/                   # Perfiles YAML incluidos (passive, low-rate, standard, stealth-*)
    ├── rules/                      # Reglas YAML de configuración (package data)
    ├── plugins/                    # Plugins base, adaptadores, correlacionador pasivo e importadores
    ├── intel/                      # Sincronización local, Debian/Ubuntu tracker, NVD/OSV/KEV/EPSS
    ├── decision/                   # Priorización SSVC y filtros OpenVEX
    ├── storage/                    # SQLite protegido, diff por hash, redacción de secretos
    └── reporting/                  # Plantilla HTML formal (principal) + JSON/SARIF/MD/OCSF/Dojo/Consola
```
