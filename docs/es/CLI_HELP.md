# Artemis — Referencia de Comandos y Opciones (`-h` / `--help`)

> *English version: [../en/CLI_HELP.md](../en/CLI_HELP.md)*

Los comandos y banderas de la CLI se escriben en **inglés** en la terminal. Esta guía explica en **español** qué hace exactamente cada comando y cada opción implementada en `src/artemis/cli.py`.

---

## 1. Comando raíz (`artemis`)

```text
Uso: artemis [OPCIONES] COMANDO [ARGUMENTOS]...
```

- **`-v, --version`**: Muestra la versión de Artemis y del esquema de datos, y termina.
- **`-h, --help`**: Muestra la ayuda en pantalla.

### Comandos principales
| Comando | Qué hace |
| :--- | :--- |
| `scan` | Ejecuta un análisis de vulnerabilidades sobre objetivos autorizados, correlaciona con la base de inteligencia local y genera los reportes. |
| `ai-analyze` | Ejecuta triaje defensivo asistido por IA sobre un reporte JSON existente (con redacción previa de credenciales). |
| `import` | Importa reportes de herramientas externas (Nmap, Nuclei, testssl, ZAP, Burp, SARIF, Greenbone) y los unifica en los formatos de Artemis. |
| `diff` | Compara dos escaneos mediante hashes estables para identificar hallazgos **nuevos**, **persistentes** y **remediados**. |
| `plugins` | Lista, inspecciona o valida plugins integrados, paquetes instalados y archivos locales en `~/.config/artemis/`. |
| `update-db` | Descarga y actualiza localmente las bases de inteligencia (CISA KEV, FIRST EPSS y Debian Security Tracker). |
| `export-db` | Empaqueta la base de datos local en `.tar.gz` junto con un archivo `.sha256` para llevarla a entornos sin internet. |
| `import-db` | Verifica la integridad SHA-256 de un paquete exportado y lo importa en el equipo local. |
| `purge` | Elimina de la base de datos local los escaneos antiguos según la política de retención. |

### Códigos de salida (para scripts y CI/CD)
- **`0`**: Finalizó correctamente sin hallazgos que superen `--fail-on`.
- **`1`**: Finalizó con hallazgos iguales o superiores al umbral `--fail-on`.
- **`2`**: Error de configuración, alcance inválido o fallo en tiempo de ejecución.

---

## 2. `artemis scan` — Ejecutar análisis de vulnerabilidades

Realiza el descubrimiento y análisis usando los plugins seleccionados, aplica el control de alcance (`ScopeGuard`) y límites de velocidad (`RateLimiter`), cruza los resultados con la base local (`cve_cache`, KEV, EPSS, SSVC), guarda el historial en SQLite y genera los entregables.

### Alcance y archivo de configuración
- **`-c, --scan-config RUTA`**: Carga opciones reutilizables desde un archivo YAML (cualquier bandera pasada en la terminal sobrescribe al archivo).
- **`-t, --target OBJETIVO`**: IP, rango CIDR, dominio o URL objetivo (se puede repetir varias veces).
- **`-T, --targets-file RUTA`**: Archivo de texto con un objetivo por línea (las líneas con `#` se ignoran).
- **`-x, --exclude OBJETIVO`**: IP, rango CIDR o host que debe excluirse siempre (se puede repetir).
- **`--window TEXTO`**: Etiqueta de la ventana de tiempo autorizada que aparecerá en el reporte.

### Selección de perfil y plugins
- **`-p, --profile NOMBRE`**: Perfil operativo a utilizar: `passive`, `low-rate`, `standard`, `stealth-low`, `stealth-mid` o `stealth-high` *(por defecto: `standard`)*.
- **`--plugins LISTA`**: Lista separada por comas de los plugins a ejecutar (ej. `nmap-discovery,http-rules`).
- **`--exclude-plugins LISTA`**: Lista separada por comas de plugins a omitir (ej. `passive-ct`).
- **`--allow-intrusive`**: Permite ejecutar plugins clasificados como `intrusive` *(por defecto desactivado)*.

### Puertos, Nmap, diagnóstico y modo autenticado
- **`--ports LISTA`**: Puertos o rangos específicos para Nmap (ej. `22,80,443,8000-8100`).
- **`--top-ports NÚMERO`**: Cantidad de puertos más comunes a escanear si no se usa `--ports` *(por defecto: `100`)*.
- **`--scan-type TIPO`**: Tipo de escaneo TCP en Nmap: `connect` (`-sT`, sin root) o `syn` (`-sS`, requiere `sudo`/root) *(por defecto: `connect`)*.
- **`--udp`**: Activa el descubrimiento de puertos UDP en Nmap (`-sU`).
- **`--os-detect`**: Activa la detección de sistema operativo en Nmap (`-O`).
- **`--skip-ping`**: Trata todos los hosts como activos sin hacer ping previo (`-Pn`).
- **`--verbose`**: Muestra en tiempo real el avance de cada plugin, pasa `-v` a Nmap y muestra la tabla de controles no evaluados en consola.
- **`--reason`**: Muestra el motivo del estado de cada puerto en Nmap (`--reason`), el tipo de evidencia en la tabla resumen y los motivos de controles omitidos.
- **`--nmap-scripts SCRIPTS`**: Scripts NSE seguros o categorías a ejecutar dentro de `nmap-discovery`.
- **`--auth-ssh USUARIO@HOST`**: Activa el inventario autenticado por SSH para revisar paquetes Debian/Ubuntu instalados (`dpkg-query`) y sus *backports*.

### Ajustes de red y HTTP (sobrescriben el perfil)
- **`--timeout SEGUNDOS`**: Sobrescribe el tiempo máximo de espera HTTP del perfil.
- **`--concurrency NÚMERO`**: Sobrescribe el número máximo de peticiones simultáneas.
- **`--rps NÚMERO`**: Sobrescribe el límite de peticiones por segundo.
- **`--user-agent TEXTO`**: Define un `User-Agent` HTTP personalizado.
- **`-H, --header TEXTO`**: Añade una cabecera HTTP personalizada `'Nombre: Valor'` (repetible).
- **`--proxy URL`**: Enruta el tráfico HTTP a través de un proxy (ej. `http://127.0.0.1:8080` para Burp Suite u OWASP ZAP).
- **`-k, --insecure`**: Acepta certificados TLS autofirmados o inválidos en comprobaciones HTTP.
- **`--no-dns-resolve`**: Omite la revalidación DNS en `ScopeGuard`.
- **`--no-nvd`**: Omite consultas en vivo a la API NVD 2.0 para los CPE descubiertos (usa únicamente el caché local).

### Entregables, filtrado y CI/CD
- **`--min-severity NIVEL`**: Oculta hallazgos por debajo de la severidad indicada (`critical`, `high`, `medium`, `low`, `info`).
- **`-f, --format FORMATOS`**: Formatos de salida separados por comas: `html`, `json`, `sarif`, `md`, `ocsf`, `jsonl`, `vex`, `dojo` *(por defecto: `html`)*.
- **`-o, --output-dir CARPETA`**: **Carpeta de salida (NO un nombre de archivo)** donde se guardan los reportes *(por defecto: `./artemis-reports`)*. Usa `-n` para elegir el nombre del archivo.
- **`-n, --name NOMBRE`**: Nombre base personalizado **sin extensión** (ej. `-n escaneo-ual` genera `escaneo-ual.html`). Por defecto usa el `scan_id`.
- **`--title TEXTO`**: Título personalizado para el reporte.
- **`--tlp NIVEL`**: Clasificación TLP: `CLEAR`, `GREEN`, `AMBER`, `AMBER+STRICT` o `RED` *(por defecto: `AMBER`)*.
- **`--soc-annex`**: Incluye la Sección 7 (Anexo de Observabilidad SOC) en el reporte HTML y en SARIF.
- **`--vex RUTA`**: Aplica un archivo OpenVEX para marcar falsos positivos confirmados como `not_affected`.
- **`--json-stdout`**: Imprime únicamente el JSON limpio por salida estándar (ideal para scripts).
- **`--fail-on NIVEL`**: Devuelve código de salida `1` si hay hallazgos iguales o mayores a ese nivel.
- **`--config RUTA`**: Directorio de configuración personalizado *(por defecto: `~/.config/artemis`)*.

### Triaje defensivo con IA (credenciales locales)
- **`--ai-provider PROVEEDOR`**: Proveedor de IA para analizar el reporte generado: `gemini`, `claude` o `deepseek` (lee `GEMINI_API_KEY`, `ANTHROPIC_API_KEY` o `DEEPSEEK_API_KEY` del entorno local).
- **`--ai-model MODELO`**: Sobrescribe el modelo por defecto del proveedor seleccionado.
- **`--ai-prompt TEXTO`**: Prompt personalizado enviado junto al reporte JSON saneado.
- **`--ai-output RUTA`**: Ruta de salida personalizada para el Markdown de triaje IA *(por defecto: `<output-dir>/<name>.ai-analysis.md`)*.

---

## 3. `artemis import` — Importar reportes externos

Lee reportes de otras herramientas, los convierte al modelo normalizado de Artemis, opcionalmente los enriquece con inteligencia local y genera un entregable unificado.

- **`INPUT_FILE`**: Ruta al archivo de entrada.
- **`--from FORMATO`** *(obligatorio)*: Formato de origen: `nmap-xml`, `nuclei-jsonl`, `testssl-json`, `zap-json`, `burp-xml`, `sarif` o `greenbone`.
- **`-f, --format FORMATOS`**: Formatos de salida (`html`, `json`, `sarif`, `md`, `ocsf`, `vex`, `dojo`) *(por defecto: `html`)*.
- **`-o, --output-dir CARPETA`**: Carpeta de salida *(por defecto: `./artemis-reports`)*.
- **`--enrich`**: Cruza los activos y CVEs importados con la base local (`cve_cache`, KEV, EPSS y SSVC).
- **`--vex RUTA`**: Aplica un documento OpenVEX.
- **`--title TEXTO`**: Título personalizado del reporte.

---

## 4. `artemis diff` — Comparar dos escaneos (Re-Test)

Compara un escaneo base contra uno posterior (por ID guardado en la BD o por ruta a archivo `.json`) usando el hash estable de cada hallazgo.

- **`BASELINE`**: ID del escaneo inicial o ruta a su archivo `.json`.
- **`CURRENT`**: ID del escaneo actual o ruta a su archivo `.json`.
- **`-f, --format FORMATO`**: Formato de salida: `console`, `html`, `json` o `md` *(por defecto: `console`)*.
- **`-o, --output RUTA`**: Ruta exacta del archivo de salida (ej. `./comparativa.html`).

---

## 5. `artemis plugins` — Gestión de plugins

Administra los plugins integrados, los paquetes externos y los módulos locales en `~/.config/artemis/`.

- **`artemis plugins list [--config RUTA]`**: Muestra todos los plugins detectados, su categoría, si son `safe` o `intrusive`, su origen y si sus binarios externos están instalados.
- **`artemis plugins info NOMBRE [--config RUTA]`**: Muestra versión, descripción y binarios requeridos de un plugin concreto.
- **`artemis plugins validate [--config RUTA]`**: Comprueba que los plugins Python locales y reglas YAML no tengan errores de sintaxis.

---

## 6. Inteligencia local y mantenimiento

- **`artemis update-db [--sources kev,epss,debian] [--debian-release bookworm]`**: Descarga y guarda localmente los catálogos de **CISA KEV**, **FIRST EPSS** y **Debian Security Tracker**.
- **`artemis export-db ARCHIVO.tar.gz`**: Exporta la base de datos local junto con su manifiesto `.sha256` para llevarla a un equipo sin internet.
- **`artemis import-db ARCHIVO.tar.gz`**: Verifica el hash `.sha256` e importa el paquete de inteligencia en el equipo local.
- **`artemis purge [--older-than 30] [--all]`**: Borra de la base local los escaneos con más de `N` días de antigüedad (o todos si se usa `--all`).

---

## 7. `artemis ai-analyze` — Triaje defensivo asistido por IA

Analiza un reporte JSON generado previamente por Artemis usando credenciales locales (`GEMINI_API_KEY`, `ANTHROPIC_API_KEY` o `DEEPSEEK_API_KEY`). Antes de enviar el contenido, elimina metadatos del operador (`operator`, `auth_id`) y enmascara tokens/credenciales con `redact_text`.

- **`REPORT`**: Ruta al archivo `.json` del reporte de Artemis.
- **`--provider PROVEEDOR`** *(obligatorio)*: `gemini`, `claude` o `deepseek`.
- **`--model MODELO`**: Sobrescribe el modelo por defecto del proveedor.
- **`--prompt TEXTO`**: Prompt de análisis defensivo (descarte de falsos positivos, priorización SSVC/KEV/EPSS y pasos de remediación).
- **`-o, --output RUTA`**: Ruta del archivo Markdown de salida *(por defecto: `<reporte>.ai-analysis.md`)*.
