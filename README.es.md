# Artemis

> *English: [README.md](README.md) · English documentation: [docs/en/](docs/en/)*

**Artemis** es una plataforma modular y no destructiva de análisis y consolidación de vulnerabilidades diseñada para **Kali Linux**. Está enfocada en la calidad de detección, la reducción de falsos positivos, la integración nativa con herramientas estándar de ciberseguridad y la generación de entregables ejecutivos y técnicos formales.

---

## Instalación (Kali Linux)

### Opción 1: Instalación global como comando CLI (Recomendado)
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis
pipx install .
artemis -h
```

### Opción 2: Entorno virtual (Desarrollo y pruebas)
```bash
git clone https://github.com/Parzi-Py/artemis.git
cd artemis
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

### Inicio rápido
```bash
artemis plugins list
artemis update-db
artemis scan -t http://127.0.0.1:3000 -p standard -f html,json -o ./reports
```

### Instalación de plugins
- **Plugins Python *drop-in*:** copia archivos `.py` en `~/.config/artemis/plugins/` y ejecuta `artemis plugins validate`.
- **Plugins empaquetados (`entry_points`):** `pipx inject artemis <paquete>` (o `.venv/bin/pip install <paquete>`).
- **Plantillas Nuclei y reglas YAML propias:** colócalas en `~/.config/artemis/nuclei-templates/` o `~/.config/artemis/rules/`.
- **Binarios opcionales en Kali:** `sudo apt install -y nmap nuclei testssl.sh whatweb wafw00f`.

---

## Capacidades principales

- **Arquitectura modular de plugins:** Plugins Python *drop-in* (`~/.config/artemis/plugins/`) y *entry points* estándar (`artemis.plugins`) con clasificación estricta `safe` / `intrusive`.
- **Compatibilidad nativa con el ecosistema:** Envuelve y normaliza herramientas líderes en lugar de reimplementarlas:
  - **Descubrimiento y análisis:** Nmap (`-oX`), Nuclei (`-jsonl` + plantillas YAML personalizadas), `testssl.sh` / `sslyze`, `whatweb` / `wafw00f` y reglas YAML propias de configuración.
  - **Importadores:** Ingiere resultados de Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0 y Greenbone/OpenVAS (`python-gvm`).
- **Inteligencia consciente de *backports*:** Combina los **Security Trackers de Debian/Ubuntu** (con semántica de versiones Debian) con **NVD API 2.0**, **CVE List V5**, **OSV.dev**, **CISA KEV** y **FIRST EPSS**, separando severidad de confianza.
- **Priorización SSVC y VEX:** Matriz de decisión explícita (SSVC) y soporte **OpenVEX** para documentar falsos positivos confirmados (`not_affected`).
- **Perfiles de cadencia y sigilo:** Perfiles YAML integrados (`passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid`, `stealth-high`) que controlan concurrencia, límite de peticiones, jitter, timing de Nmap, decoys y rotación de User-Agent. Los perfiles de sigilo están orientados a **ejercicios de detección SOC/Blue Team**.
- **Entregables ejecutivos y técnicos:**
  - **Entregable principal:** Reporte HTML formal autocontenido (CSP estricta, `autoescape=True`, listo para imprimir a PDF, sin dependencias externas).
  - **Formatos alternativos:** `json`, `jsonl`, `sarif` (2.1.0), `md`, `ocsf` y `vex`, además de códigos de salida para CI (`0`/`1`/`2`).
- **Seguridad por diseño:** Compuerta única de salida de red (`NetworkGate`) con revalidación de IP en DNS y redirecciones, prohibición de `shell=True`, redacción automática de secretos, almacenamiento local protegido (`0700`/`0600`) y registro explícito de controles `NOT_TESTED` / `INCONCLUSIVE`.
- **Registro de operaciones local cifrado:** `LocalAuditLog` (`src/artemis/core/audit.py`) mantiene un registro estrictamente local y cifrado (Fernet) para depuración y análisis de fallos. No registra identidad del operador, ID de autorización, IP/dominio objetivo ni hallazgos; nunca se emite a la red.

> **Nota técnica sobre evasión:** Los perfiles de sigilo **no** utilizan fragmentación TCP (`-f`), manipulación de TTL (`--ttl`) ni MAC spoofing (`--spoof-mac`). En redes modernas con Suricata/Zeek, estas técnicas activan alertas de anomalía de protocolo y producen el efecto contrario al buscado. La evasión efectiva se basa en reducir la densidad de tráfico (timing lento), añadir jitter, rotar User-Agent y evitar redirecciones que puedan revelar infraestructura fuera de alcance.

---

## Política de idioma

- **CLI e interfaz de la herramienta:** **Inglés por defecto** (comandos, banderas, salida `-h`/`--help`, mensajes de consola y etiquetas del reporte por defecto).
- **Documentación y manuales:** Mantenidos en **inglés** (`docs/en/`) y **español** (`docs/es/`).

---

## Índice de documentación

| Documento | Español | English |
| :--- | :--- | :--- |
| **Arquitectura y sistema de plugins** | [docs/es/ARCHITECTURE.md](docs/es/ARCHITECTURE.md) | [docs/en/ARCHITECTURE.md](docs/en/ARCHITECTURE.md) |
| **Plan de acción y roadmap** | [docs/es/ACTION_PLAN.md](docs/es/ACTION_PLAN.md) | [docs/en/ACTION_PLAN.md](docs/en/ACTION_PLAN.md) |
| **Manual de usuario** | [docs/es/USER_MANUAL.md](docs/es/USER_MANUAL.md) | [docs/en/USER_MANUAL.md](docs/en/USER_MANUAL.md) |
| **Referencia CLI `-h`** | [docs/es/CLI_HELP.md](docs/es/CLI_HELP.md) | [docs/en/CLI_HELP.md](docs/en/CLI_HELP.md) |

---

## Estado del proyecto

**Etapa actual:** Arquitectura, especificaciones y documentación completadas. Listo para iniciar la implementación de la **Fase 1 (MVP)**.