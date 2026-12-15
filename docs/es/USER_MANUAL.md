# Artemis — Manual de Usuario

> *English version: [../en/USER_MANUAL.md](../en/USER_MANUAL.md)*

---

## 1. Requisitos e Instalación (Kali Linux)

### Requisitos
- **Sistema operativo:** Kali Linux (o cualquier distribución Linux basada en Debian/Ubuntu).
- **Python:** 3.11 o superior.
- **Herramientas externas recomendadas (opcionales; detectadas automáticamente por los plugins):**
  - `nmap`, `nuclei`, `testssl.sh` (o `sslyze`), `whatweb`, `wafw00f`.
  - Si falta alguna herramienta externa, Artemis registra ese control como `NOT_TESTED` en lugar de fallar.

### Instalación (una vez construida la Fase 1)
```bash
pipx install .
artemis -h
```

### Variables de entorno opcionales
```bash
export ARTEMIS_NVD_API_KEY="tu-api-key-de-nvd"
```
> Nunca guardes claves de API en archivos de configuración planos ni las pases como argumentos en la línea de comandos.

---

## 2. Inicio Rápido

1. **Consultar la ayuda principal (CLI en inglés por defecto):**
   ```bash
   artemis -h
   ```
2. **Verificar plugins descubiertos y disponibilidad de binarios:**
   ```bash
   artemis plugins list
   artemis plugins validate
   ```
3. **Sincronizar la base de inteligencia local (Fase 2+):**
   ```bash
   artemis update-db
   ```
4. **Ejecutar tu primer análisis (genera el reporte HTML formal por defecto):**
   ```bash
   artemis scan -t 192.168.56.10 -p standard -o ./reports
   ```

---

## 3. Control de Alcance y Perfiles de Cadencia

Artemis aplica una compuerta única (**NetworkGate**) en cada conexión saliente:
- Solo se comunica con objetivos explícitamente autorizados (`-t` / `-T`).
- Los objetivos excluidos (`-x`) se bloquean siempre, incluso si un registro DNS o una redirección HTTP apunta hacia ellos.

### Perfiles disponibles (`-p / --profile`)
| Perfil | Comportamiento | Uso recomendado |
| :--- | :--- | :--- |
| `passive` | Cero paquetes hacia el objetivo (solo OSINT, `crt.sh` y DNS pasivo). | Descubrimiento externo inicial sin tocar la infraestructura objetivo. |
| `low-rate` | Concurrencia mínima, límite estricto de peticiones por segundo y pausas entre fases. | Redes de producción sensibles o comparativas de línea base con el SOC. |
| `standard` | Concurrencia equilibrada y *timeouts* estrictos. | Evaluaciones de vulnerabilidades autorizadas habituales. |

Puedes personalizar perfiles creando archivos en `~/.config/artemis/profiles/<nombre>.yaml`.

---

## 4. Entregables y Formatos de Salida

### Entregable principal: Reporte HTML Formal (`--format html`)
Por defecto, `artemis scan` genera un **reporte HTML formal autocontenido** (`report_formal.html.j2`):
- **100 % offline y sin JavaScript:** Protegido por una política CSP estricta (`default-src 'none'`).
- **Secciones ejecutivas y técnicas:** Cabecera TLP, tarjetas de resumen ejecutivo, alcance y exclusiones, inventario de activos, tabla priorizada + fichas de hallazgos con evidencia redactada, sección explícita de controles `NOT_TESTED`, trazabilidad y **Anexo opcional de Observabilidad SOC** (`--soc-annex`).
- **Exportar a PDF:** Abre el archivo HTML en cualquier navegador y selecciona **Imprimir → Guardar como PDF** (incluye estilos claros optimizados para impresión).

### Múltiples formatos en una sola ejecución
Combina los formatos que necesites con `-f / --format`:
```bash
artemis scan -t https://lab.local -f html,sarif,json,md -o ./reports
```
Para pipelines de CI/CD, usa `--json-stdout` y `--fail-on`:
```bash
artemis scan -t 10.10.0.5 --json-stdout --fail-on high > report.json
```

---

## 5. Cómo Añadir Plugins y Módulos Externos

Artemis ofrece cuatro mecanismos sencillos para ampliar su cobertura sin tocar el núcleo:

1. **Plugins Python *drop-in*:**
   Copia cualquier archivo `.py` que implemente `PluginBase` en `~/.config/artemis/plugins/`. Valídalo con `artemis plugins validate`.
2. **Plugins Python empaquetados (`entry_points`):**
   Instala paquetes de plugins de terceros en el entorno de Artemis:
   ```bash
   pipx inject artemis artemis-plugin-ejemplo
   ```
3. **Plantillas y scripts compatibles (sin escribir Python):**
   - **Plantillas YAML de Nuclei:** Coloca tus `.yaml` personalizados en `~/.config/artemis/nuclei-templates/`.
   - **Scripts NSE de Nmap:** Coloca scripts `.nse` seguros en `~/.config/artemis/nse/` o indícalos con `--nmap-scripts`.
   - **Reglas YAML de configuración propia:** Añade archivos `.yaml` en `~/.config/artemis/rules/`.
4. **Importar reportes de otras herramientas:**
   Consolida resultados externos en el reporte HTML formal de Artemis:
   ```bash
   artemis import --from nmap-xml scan.xml --enrich -f html,sarif -o ./reports
   artemis import --from zap-json zap_report.json -f html -o ./reports
   ```

> **Compuerta de seguridad:** Los plugins marcados como `intrusive` se omiten por defecto y solo se ejecutan si pasas explícitamente `--allow-intrusive`.

---

## 6. Re-Test (`diff`), Falsos Positivos (`VEX`) y Modo Offline

### Comparación entre escaneos (`diff`)
Compara un escaneo inicial frente a un re-test posterior usando hashes estables:
```bash
artemis diff scan_2026_01 scan_2026_02 -f html -o ./diff-report.html
```

### Gestión de falsos positivos confirmados (OpenVEX)
Pasa un documento OpenVEX (`--vex verified.vex.json`) en `scan` o `import` para marcar hallazgos confirmados como no afectados (`not_affected`) manteniendo la trazabilidad completa.

### Operación en entornos sin internet (Offline)
En un equipo con conexión:
```bash
artemis update-db
artemis export-db artemis-intel-bundle.tar.gz
```
En el equipo Kali aislado:
```bash
artemis import-db artemis-intel-bundle.tar.gz
```

### Retención y limpieza de datos
Elimina escaneos y registros locales con más de 30 días:
```bash
artemis purge --older-than 30
```

---

## 7. Cómo Interpretar los Indicadores del Reporte

- **Severidad (`CVSS`) vs. Confianza (`HIGH` / `MEDIUM` / `LOW`):** Artemis nunca rebaja silenciosamente la severidad si la confianza es baja. Un hallazgo `CRITICAL` con confianza `LOW` (por ejemplo, inferido solo por banner sin confirmar *backports* de Debian) se marca como **`Verify`** para validación manual.
- **`KEV`:** Vulnerabilidad incluida en el catálogo CISA KEV (explotación activa confirmada en el mundo real).
- **`EPSS`:** Probabilidad de explotación en los próximos 30 días (destacada cuando es ≥ 10 %).
- **`SSVC`:** Prioridad explícita de remediación (`Act`, `Attend`, `Track*`, `Track`).
- **`NOT_TESTED`:** Controles que no pudieron ejecutarse (timeout, herramienta faltante o falta de credenciales). Nunca debe interpretarse como "sin vulnerabilidades".
