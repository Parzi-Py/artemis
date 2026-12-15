# Artemis — Plan de Acción y Roadmap de Implementación

> *English version: [../en/ACTION_PLAN.md](../en/ACTION_PLAN.md)*

Este documento define el plan de construcción por fases de **Artemis** para **Kali Linux**, detallando tareas concretas, dependencias y criterios de aceptación para cada etapa. No se escribe código hasta aprobar este plan.

---

## Fase 1 — Núcleo, Motor de Plugins y Reporte HTML Formal (MVP)

**Objetivo:** Entregar una CLI funcional y probada (`artemis`) en inglés por defecto, con control estricto de alcance, carga de plugins, descubrimiento pasivo + Nmap, reglas HTTP YAML y el reporte HTML formal como entregable principal.

### Tareas
1. **Empaquetado y base del proyecto:**
   - Configurar `pyproject.toml` (Python 3.11+, `typer`, `rich`, `pydantic`, `httpx`, `jinja2`, `PyYAML`, `dnspython`, *package data* para `rules/` y `profiles/`, comando CLI `artemis` y grupo de entry points `artemis.plugins`).
   - Fijar dependencias con hashes y preparar el entorno de pruebas (`pytest`, `hypothesis`, `vcrpy`).
2. **Contratos de datos (`models.py`):**
   - Implementar `Asset`, `Finding` (`schema_version`, `stable_hash`, `evidence`, `confidence`, `status`, `source_plugin`, `ssvc_action`), `NotTested` y `ScanReport`.
3. **Compuerta única de salida de red (`network_gate.py`):**
   - Implementar `ScopeGuard` (IPv4/IPv6, CIDR, exclusiones, normalización IDN, validación de IP resuelta en DNS y revalidación en redirecciones HTTP).
   - Implementar `RateLimiter` guiado por perfiles YAML (`passive.yaml`, `low-rate.yaml`, `standard.yaml`) con sobrescritura de usuario en `~/.config/artemis/profiles/`.
4. **Gestor de plugins (`plugin_manager.py` + `plugins/base.py`):**
   - Carga dinámica de plugins integrados, `entry_points` de Python (`artemis.plugins`) y plugins locales *drop-in* (`~/.config/artemis/plugins/`).
   - Control estricto de categorías `safe` / `intrusive` (`--allow-intrusive`) y verificación previa de binarios requeridos.
5. **Primeros plugins incluidos:**
   - `passive_ct`: Certificate Transparency (`crt.sh`) + enumeración DNS pasiva.
   - `nmap_adapter`: Wrapper seguro (sin `shell=True`) para Nmap con parser XML `-oX`, extracción de CPE y soporte de scripts NSE seguros.
   - `http_rules`: Evaluador declarativo de reglas YAML propias para cabeceras de seguridad HTTP.
6. **Entregables iniciales:**
   - Implementar `html_out.py` usando la plantilla Jinja2 formal (`report_formal.html.j2`, `autoescape=True`, enlaces estrictamente HTTPS).
   - Implementar `json_out.py`, resumen en consola con Rich (limpieza de secuencias ANSI) y códigos de salida CI (`0`, `1`, `2`, `--fail-on`).
7. **Suite de pruebas Fase 1:**
   - Pruebas basadas en propiedades (`hypothesis`) para `ScopeGuard` (CIDR solapados, IPv6, IDN, mayúsculas, redirecciones).
   - Pruebas del cargador de plugins y pruebas XSS/`autoescape` en el render HTML.

### Criterios de aceptación
- `artemis -h` y la ayuda de todos los subcomandos se muestran correctamente en inglés.
- `artemis plugins list` y `artemis plugins validate` detectan plugins integrados y *drop-in*.
- `artemis scan` genera un reporte HTML formal válido (CSP estricta) y salida JSON contra un laboratorio local.
- Todas las pruebas de Fase 1 pasan en `pytest`.

---

## Fase 2 — Inteligencia Local, Resolución de Backports y Adaptadores Externos

**Objetivo:** Eliminar falsos positivos por banners, incorporar inteligencia CVE con modo offline e integrar herramientas maduras de Kali Linux.

### Tareas
1. **Almacenamiento protegido (`storage/`):**
   - Base de datos SQLite (con soporte opcional SQLCipher), permisos `0700`/`0600`, retención configurable, comando `artemis purge` y redacción automática de cabeceras `Authorization`, `Cookie` y `Set-Cookie`.
2. **Sincronización de inteligencia (`intel/`):**
   - `artemis update-db` con sincronización incremental, *backoff* exponencial y registro de procedencia (fuente, fecha, versión del dataset).
   - Integración de **Debian/Ubuntu Security Trackers** (`python-debian` / `dpkg --compare-versions`), **NVD API 2.0** (API key por variable de entorno), **CVE List V5**, **OSV.dev** (`querybatch`), **CISA KEV** y **FIRST EPSS**.
   - Implementar `artemis export-db` / `artemis import-db` con verificación SHA-256 para entornos sin conexión.
3. **Correlación y motor de decisión SSVC (`matcher.py`, `ssvc.py`):**
   - Resolver *backports* de paquetes Linux mediante los trackers de distro primero; respaldo por nombre normalizado con confianza `LOW` y estado `verify`.
   - Calcular acción **SSVC** (`Act`, `Attend`, `Track*`, `Track`) manteniendo severidad y confianza separadas.
4. **Adaptadores de herramientas externas:**
   - `tls_adapter`: Wrapper para `testssl.sh` / `sslyze` con control de concurrencia y espaciado.
   - `web_fp_adapter`: Wrapper para `whatweb` y `wafw00f`.
   - `nuclei_adapter`: Wrapper para `nuclei -jsonl` con soporte de plantillas personalizadas en `~/.config/artemis/nuclei-templates/` y exclusión de tags intrusivos por defecto.
   - **Modo autenticado:** Lectura vía SSH/local de paquetes instalados para detección precisa y de bajo ruido.

### Criterios de aceptación
- Las pruebas unitarias de *backports* Debian/Ubuntu confirman que los paquetes parcheados no generan falsos positivos.
- `update-db`, `export-db` e `import-db` funcionan de extremo a extremo con hashes verificables.
- Los adaptadores registran `NOT_TESTED` de forma limpia cuando falta un binario opcional.

---

## Fase 3 — Interoperabilidad Empresarial, `diff` de Re-Test y Observabilidad SOC

**Objetivo:** Permitir la consolidación de múltiples herramientas, comparación entre escaneos y entregables orientados a observabilidad SOC / Purple Team.

### Tareas
1. **Importadores multiherramienta (`plugins/importers/`):**
   - Importar Nmap XML, Nuclei JSONL, testssl JSON, OWASP ZAP JSON, Burp XML, SARIF 2.1.0 y Greenbone/OpenVAS (`python-gvm`) hacia el modelo unificado `Finding` para generar un único reporte HTML formal.
2. **Formatos de exportación adicionales:**
   - `sarif_out.py` (SARIF 2.1.0), `ocsf_out.py` (OCSF / ECS JSONL), `report.md.j2` (Markdown), exportador DefectDojo y soporte **OpenVEX** (`vex.py`) para falsos positivos confirmados (`not_affected`).
3. **Comparación para re-test (`diff.py`):**
   - Implementar `artemis diff <scan_a> <scan_b>` usando hashes estables para clasificar hallazgos **nuevos**, **persistentes** y **remediados**.
4. **Anexo de observabilidad SOC:**
   - Sección 7 opcional en el reporte HTML con el resumen de fases ejecutadas, perfil usado, telemetría esperada en el SIEM y sensores sugeridos.
5. **Empaquetado y cadena de suministro:**
   - Generación de SBOM, firma de *releases* y verificación de instalación limpia en Kali Linux mediante `pipx install .`.

### Criterios de aceptación
- La importación de resultados de Nmap/Nuclei/ZAP/Burp genera un entregable unificado en HTML formal + SARIF.
- `artemis diff` rastrea correctamente las remediaciones entre dos escaneos consecutivos.
- Instalación limpia con `pipx install .` verificada en Kali Linux.
