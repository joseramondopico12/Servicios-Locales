# Informe de Auditoría y Remediación de Seguridad (Fase 1 & Fase 2 - v1.1)
**Fecha de actualización:** 30 de Noviembre de 2026 (Rama `v1.1` — Issue `#1`)
**Alcance vigente:** Stack Fase 1 (`reverse-proxy`, `docker-socket-proxy`, `dashboard`, `omnivision-ui`, `syslog-engine`, `suricata-ids`, `suricata-updater`, `db`, `stremio-server`; servicios heredados `domo-hub` y `cve-radar` retirados) y Stack Fase 2 (`wazuh.indexer`, `wazuh.manager`, `wazuh.dashboard`, `n8n`, `telegram-poller`).

## 0. Remediaciones Incorporadas en v1.1 (Auditoría 2026-11-30)

- **Aislamiento Docker:** Retirado `/var/run/docker.sock` de `dashboard` y `omnivision-ui`; sustituido por `tecnativa/docker-socket-proxy:v0.5.0` (`EXEC=0`) en red interna y sidecar `suricata-updater`.
- **Backup real de MongoDB:** `POST /api/database/backup` vuelca colecciones reales de `omnivision` en `.tar.gz` verificando cabecera gzip (`1f 8b`), sin `docker exec` ni `mockMeta`.
- **TLS local, Cookies `HttpOnly` y Revocación:** Añadido Caddy (`:443`/`:8443`) con HSTS, migración de `localStorage`/`?token=` a cookies `HttpOnly; SameSite=Strict; Secure`, `tokenVersion` revocable y tickets efímeros para WS/exportaciones.
- **Anti-XSS y UI/UX:** Eliminados `onclick` inline, validado esquema `http:`/`https:`, SRI en `chart.js@4.4.6`, formularios con `minlength="12"`, modales/toasts propios, banner `#idsAlertBanner` activo y filtro estructurado `clave=valor`.
- **Anti-SSRF y RBAC:** Unificados `/api/remote` y `/api/system/remote` bajo admin con `dns.lookup` + bloqueo de IPv6 mapeado (`::ffff:`) y allowlist `REMOTE_ALLOWED_HOSTS`.
- **Permisos y E/S Async:** Puertos internos no privilegiados (`3000`/`8080`) para `USER node`, `omnivision-settings.json` en `/app/data`, `syslog-ng.conf` con grupo `1000`/`0660`, corrección `Invalid Date` en Suricata `fast.log` y lectura/tailing asíncrono con `fs.promises`.
- **Hardening Fase 2:** Eliminadas credenciales fijas en `opensearch_dashboards.yml` y `<cluster><key>` en `wazuh_manager.conf`, activada verificación TLS y `cookie.secure: true`, eliminada colisión de reglas Wazuh (`100060`–`100083`), añadido `cap_drop: [ALL]`, fijado `node:20.18.1-alpine` y endurecido `telegram-poller` a modo *fail-closed*.

---

## 1. Histórico de Diagnóstico Inicial (v1.0)

| Vector / Control Evaluado | Diagnóstico Previo (Auditorías) | Nivel de Riesgo | Estado Post-Remediación |
| :--- | :--- | :---: | :---: |
| **Control CIS-09 (Blue Team)** | Visibilidad de Telemetría Syslog / SIEM: **NO DETECTADO** (Puntuación CIS: 95/100) | **Medio / Auditoría** | ✅ Resuelto en Docker Compose + Guía MikroTik |
| **Cabecera `X-Powered-By`** | Expuesta en puertos 80, 8080, 8085, 8086 revelando `Express/Node.js` | **Medio** | ✅ Eliminada y deshabilitada en los 4 servicios |
| **Cabecera `Content-Security-Policy` (CSP)** | Ausente en todos los microservicios web | **Bajo / Medio** | ✅ Implementada CSP restrictiva en los 4 servicios |
| **Cabecera `X-Frame-Options` (Clickjacking)** | Ausente en respuestas de error y no normalizada | **Bajo / Medio** | ✅ Configurada `SAMEORIGIN` globalmente |
| **Respuestas 200 en Rutas Falsas (`/admin`, `/swagger-ui.html`, `/dashboard`)** | El wildcard de SPA en DomoHub respondía `200 OK` a cualquier ruta escaneada | **Medio (Falso Positivo / Exposición)** | ✅ Corregido: 404 estricto para rutas no mapeadas |
| **Destrucción de Evidencia Syslog (`/api/logs/clear`)** | Truncado físico del fichero de logs accesible sin autenticación en OmniVision | **Crítico** | ✅ Protegido con `requireAdminAuth` |
| **Lectura de Logs Docker (`/api/docker/containers/:id/logs`)** | Acceso a logs de cualquier contenedor en el host sin autenticación previa | **Alto** | ✅ Protegido con `requireAdminAuth` |
| **Inyección de Alertas IDS Falsas (`/api/test-alert`)** | Inyección de logs IDS falsos sin autenticación | **Medio / Alto** | ✅ Protegido con `requireAdminAuth` |
| **Modificación de Configuración (`/api/settings`, `/api/suricata/update-rules`)** | Modificación de ajustes y activación de reglas sin autenticación en OmniVision | **Alto** | ✅ Protegido con `requireAdminAuth` |
| **Exportación de Ajustes Dashboard (`/api/settings/export`)** | Descarga de configuración del sistema sin requerir rol `admin` | **Alto** | ✅ Protegido con `requireAdmin` + token seguro |
| **Dependencia Express vulnerable (CVEs 2024-xxxx)** | Express `4.18.2` / `4.19.2` con vulnerabilidades en parser y static | **Crítico / Alto** | ✅ Actualizado a `^4.21.2` en todos los proyectos |
| **Contenedor Syslog (Puerto 514 UDP/TCP)** | Posible fallo de enlace de puerto privilegiado en Linux en balabit/syslog-ng | **Medio** | ✅ Añadida capability `NET_BIND_SERVICE` en Compose |

---

## 2. Detalle de Vulnerabilidades Identificadas y Medidas Aplicadas

### A. Hardening HTTP y Protección de Cabeceras (OWASP / CIS)
Se implementó un middleware defensivo unificado en los 4 servicios Node.js (`dashboard`, `omnivision`, `domohub`, `cveradar`):
1. **Ocultación de Huella Tecnológica:**
   - `app.disable('x-powered-by');`
   - `res.removeHeader('X-Powered-By');`
2. **Defensa contra Clickjacking y XSS:**
   - `X-Frame-Options: SAMEORIGIN`
   - `X-Content-Type-Options: nosniff`
   - `Referrer-Policy: strict-origin-when-cross-origin`
   - `X-XSS-Protection: 1; mode=block`
   - `Cross-Origin-Opener-Policy: same-origin`
   - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
3. **Content-Security-Policy (CSP):**
   - Implementada directiva adaptada para permitir recursos locales, WebSockets y CDNs autorizadas (Google Fonts, FontAwesome, Leaflet, Chart.js, OpenStreetMap), bloqueando cualquier inyección de recursos no autorizados o iframing malicioso.

### B. Bloqueo Proactivo de Escaneos y Protección de Ficheros Ocultos (.env, .git)
En cumplimiento con la recomendación prioritaria Nº 1 del informe Red Team:
- Se añadió un middleware de inspección de rutas que intercepta de forma estricta cualquier intento de acceso a:
  - Archivos ocultos (`/.env*`, `/.git*`, `/.svn*`, `*.conf`, `*.bak`, `docker*`) respondiendo inmediatamente con **HTTP 403 Forbidden**.
  - Peticiones de reconocimiento habituales de herramientas automatizadas (`/swagger*`, `/actuator*`, `/api-docs*`, `/wp-*`) respondiendo con **HTTP 404 Not Found**.
- Se configuró `dotfiles: 'deny'` en el middleware de archivos estáticos de Express.

### C. Eliminación de Falsos Positivos de Rutas Administrativas en DomoHub
- En `domohub/server.js`, el enrutador wildcard `app.get('*')` servía `index.html` con código `HTTP 200 OK` ante cualquier ruta inexistente.
- El escáner de Red Team detectó que `/admin`, `/dashboard` y `/swagger-ui.html` respondían 200 OK.
- **Solución:** Se limitó la entrega del frontend SPA exclusivamente a `app.get('/')` y se configuró un manejador 404 explícito para el resto de rutas.

### D. Cierre de Brechas de Control de Acceso (Autenticación & Autorización)
1. **OmniVision (`omnivision/server.js`):**
   - Endpoint `/api/logs/clear` (Destrucción de logs): ahora exige obligatoriamente `requireAdminAuth`.
   - Endpoint `/api/docker/containers/:id/logs` (Lectura de logs Docker del host): exige `requireAdminAuth`.
   - Endpoint `/api/settings` (POST, Modificación de ajustes): exige `requireAdminAuth`.
   - Endpoint `/api/suricata/update-rules` (Actualización de reglas IDS): exige `requireAdminAuth`.
   - Endpoint `/api/test-alert` (Inyección de alertas IDS): exige `requireAdminAuth`.
   - Endpoint `/api/system/remote-host` (POST): exige `requireAdminAuth`.
2. **Dashboard (`dashboard/server.js`):**
   - Endpoint `/api/settings/export` (Backup de configuración): exige obligatoriamente rol de administrador (`requireAdmin`).
   - Endpoint `/api/settings` (GET): exige sesión activa (`requireAuth`).
   - Autenticación por defecto: se añadió soporte para la variable `ADMIN_DEFAULT_PASSWORD` en `.env` y alerta explícita en consola si se utiliza la clave trivial por defecto `admin`.
   - Frontend `dashboard/public/app.js`: se actualizó la exportación de backups para adjuntar el token de sesión (`?token=...`).

### E. Remediación de CVEs de Dependencias
Se actualizaron los manifiestos `package.json` de todos los microservicios:
- `cveradar`: `express ^4.18.2` ➔ `^4.21.2`
- `dashboard`: `express ^4.19.2` ➔ `^4.21.2`
- `omnivision`: `express ^4.19.2` ➔ `^4.21.2`
- `domohub`: `express ^4.19.2` ➔ `^4.21.2`

Esta actualización mitiga vulnerabilidades conocidas en `path-to-regexp`, `body-parser` y `serve-static` detectadas durante la correlación de CVEs del Red Team.

### F. Resolución del Hallazgo CIS-09 (Blue Team - Telemetría Syslog / SIEM)
Para garantizar que el servicio `syslog-engine` (balabit/syslog-ng) en `192.168.250.127:514`:
1. Se añadió `cap_add: [NET_BIND_SERVICE]` en `docker-compose.yml` para asegurar que el demonio pueda enlazar el puerto privilegiado 514 en Linux sin restricciones de kernel o privilegios.
2. Para que el router MikroTik (192.168.250.1) remita activamente los eventos hacia este servidor y obtenga el 100/100 en la auditoría CIS, ejecutar en la consola de RouterOS:
   ```routeros
   /system logging action add name=omnivision target=remote remote=192.168.250.127 remote-port=514 src-address=192.168.250.1
   /system logging add action=omnivision topics=critical
   /system logging add action=omnivision topics=error
   /system logging add action=omnivision topics=warning
   /system logging add action=omnivision topics=info
   /system logging add action=omnivision topics=account
   ```

---

## 3. Instrucciones para Aplicar los Cambios en el Host (`192.168.250.127`)

Una vez transferidos o commiteados los archivos modificados a la máquina de producción:

```bash
# 1. Situarse en el directorio del proyecto
cd /ruta/hacia/Fase1

# 2. Reconstruir los contenedores con las nuevas versiones y configuraciones de seguridad
docker compose build --no-cache

# 3. Reiniciar los servicios
docker compose down && docker compose up -d

# 4. Verificar el estado de los servicios y healthchecks
docker compose ps
```
