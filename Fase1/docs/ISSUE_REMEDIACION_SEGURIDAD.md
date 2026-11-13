# 🔒 [SECURITY] Remediación integral de vulnerabilidades y hardening de seguridad v1.0 (Auditorías Blue Team & Red Team)

**Tipo:** Seguridad / Hardening / Auditoría  
**Estado:** ✅ Resuelto / Cerrado en v1.0  
**Severidad Global:** Alta (CVSS Base score equivalente ~7.8 - 8.5 en endpoints sin autenticación)  
**Etiquetas:** `security`, `hardening`, `audit`, `owasp`, `cis-controls`, `v1.0`  
**Host Afectado:** `192.168.250.127` (Servidor de Producción Homelab / Local Services)  
**Informes de Auditoría de Referencia:**
1. *Informe de Auditoría Interna de Red (Blue Team)* (`Informe_BlueTeam_Auditoria_20261112_115001.pdf`)
2. *Informe Ejecutivo de Exposición y Red Team* (`Informe_RedTeam_Auditoria_20261112_121853.pdf`)

---

## 📌 1. Resumen del Issue

Tras las auditorías combinadas de **Blue Team** (auditoría de configuración de controles CIS) y **Red Team** (análisis de exposición de servicios web, escaneo de rutas y correlación de vulnerabilidades conocidas) ejecutadas sobre el host de despliegue, se identificaron varios vectores de riesgo en los microservicios web y en la configuración de la infraestructura Docker.

Este issue documenta la identificación, impacto, remediación aplicada y verificación técnica de todas las vulnerabilidades detectadas, garantizando el cumplimiento normativo OWASP Top 10 y CIS Controls v8.

---

## 🎯 2. Matriz de Vulnerabilidades Reportadas y Resueltas

| ID | Vulnerabilidad / Vector Detectado | Severidad | Módulo / Servicio | Estado |
| :--- | :--- | :---: | :--- | :---: |
| **SEC-01** | **Destrucción de Evidencia Syslog sin Autenticación (`/api/logs/clear`)** | **Crítico** | `omnivision/server.js` | ✅ Resuelto |
| **SEC-02** | **Acceso a Logs de Contenedores del Host sin Autenticación (`/api/docker/containers/:id/logs`)** | **Alto** | `omnivision/server.js` | ✅ Resuelto |
| **SEC-03** | **Modificación No Autorizada de Ajustes y Reglas IDS (`/api/settings`, `/api/suricata/update-rules`, `/api/test-alert`, `/api/system/remote-host`)** | **Alto** | `omnivision/server.js` | ✅ Resuelto |
| **SEC-04** | **Exportación No Autorizada de Copias de Seguridad del Hub (`/api/settings/export`)** | **Alto** | `dashboard/server.js` | ✅ Resuelto |
| **SEC-05** | **Fuga de Huella Tecnológica (Cabecera `X-Powered-By: Express`)** | **Medio** | Todos (`dashboard`, `omnivision`, `domohub`, `cveradar`) | ✅ Resuelto |
| **SEC-06** | **Ausencia de Content-Security-Policy (CSP) y Cabeceras Modernas** | **Medio** | Todos (`dashboard`, `omnivision`, `domohub`, `cveradar`) | ✅ Resuelto |
| **SEC-07** | **Exposición Potencial a Escaneo de Archivos Sensibles (`.env`, `.git`, `.bak`, `.conf`, `docker`)** | **Alto** | Todos (`dashboard`, `omnivision`, `domohub`, `cveradar`) | ✅ Resuelto |
| **SEC-08** | **Falsos Positivos y Respuestas 200 OK en Rutas Inexistentes / Administrativas (`/admin`, `/swagger-ui.html`)** | **Medio** | `domohub/server.js` | ✅ Resuelto |
| **SEC-09** | **Dependencias Desactualizadas con CVEs Conocidos (Express 4.18.2 / 4.19.2)** | **Alto** | Todos (`package.json`) | ✅ Resuelto |
| **SEC-10** | **Control CIS-09: Telemetría Syslog / SIEM No Asegurada en Puerto 514 (Linux Capabilities)** | **Medio** | `docker-compose.yml` (`syslog-engine`) | ✅ Resuelto |

---

## 🔍 3. Análisis Detallado de Vulnerabilidades y Soluciones

### 🛡️ SEC-01 & SEC-02 & SEC-03: Control de Acceso y Autorización en OmniVision
- **Problema:** Los endpoints administrativos `/api/logs/clear`, `/api/docker/containers/:id/logs`, `/api/settings` (POST), `/api/suricata/update-rules` (POST), `/api/test-alert` (POST) y `/api/system/remote-host` (POST) eran accesibles mediante peticiones HTTP directas sin requerir sesión autenticada. Un actor malicioso en la red local podía borrar evidencias forenses de intrusión, inyectar falsas alarmas, reescribir reglas IDS o leer registros de cualquier contenedor Docker en el host.
- **Remediación:** Se aplicó el middleware estricto `requireAdminAuth` a todos estos endpoints, exigiendo token de autenticación válido (`token=...` o cabecera `Authorization`). Peticiones no autorizadas son rechazadas con **HTTP 401 Unauthorized** `{ success: false, error: "No autorizado" }`.

### 🛡️ SEC-04: Protección de Backups y Configuración en Dashboard
- **Problema:** La ruta `/api/settings/export` permitía la descarga del archivo de configuración sin exigir rol de administrador, exponiendo datos de configuración y nombres de nodos.
- **Remediación:** Se aseguró `/api/settings/export` con el middleware `requireAdmin` y soporte para validación del token de sesión en la query URL (`?token=...`). Se protegió `GET /api/settings` con `requireAuth`. Se actualizó el cliente web `dashboard/public/app.js` para adjuntar de forma transparente el token en cada descarga.

### 🛡️ SEC-05: Ocultación de Huella Tecnológica (Anti-Fingerprinting)
- **Problema:** En los 4 microservicios web (puertos 80, 8080, 8085 y 8086), Express respondía con la cabecera `X-Powered-By: Express`, facilitando a herramientas de reconocimiento (Nmap, WhatWeb, Nikto) perfilar la tecnología y versiones en uso.
- **Remediación:** Se configuró `app.disable('x-powered-by');` y `res.removeHeader('X-Powered-By');` en un middleware de seguridad global en cada servicio.

### 🛡️ SEC-06: Despliegue de Content-Security-Policy (CSP) y Hardening OWASP
- **Problema:** Ausencia de directivas CSP permitía potencialmente ataques de XSS almacenado/reflejado, inyección de recursos no confiables y Clickjacking.
- **Remediación:** Se implementó una política `Content-Security-Policy` restrictiva adaptada a cada microservicio (permitiendo scripts propios, WebSockets `ws:`/`wss:`, y CDNs requeridas por mapas y gráficos como Leaflet, OpenStreetMap, Chart.js, FontAwesome y Google Fonts). Además, se incorporaron:
  - `X-Frame-Options: SAMEORIGIN`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `X-XSS-Protection: 1; mode=block`
  - `Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=()`
  - `Cross-Origin-Opener-Policy: same-origin`

### 🛡️ SEC-07: Bloqueo Proactivo de Escaneos y Ficheros Sensibles
- **Problema:** Escáneres automatizados buscan rutinariamente archivos de credenciales (`.env`), repositorios de código (`.git`), respaldos (`.bak`), archivos de configuración (`.conf`) o comandos Docker.
- **Remediación:**
  - Se añadió un middleware de inspección de rutas que evalúa de forma canónica y en minúsculas el path solicitado: cualquier intento hacia `/.env*`, `/.git*`, `/.svn*`, `*.conf`, `*.bak` o `docker*` se aborta con **HTTP 403 Forbidden**.
  - Peticiones hacia endpoints de reconocimiento automatizado (`/swagger*`, `/actuator*`, `/api-docs*`, `/wp-*`) devuelven **HTTP 404 Not Found**.
  - Se configuró `dotfiles: 'deny'` en el middleware `express.static` de todos los proyectos.

### 🛡️ SEC-08: Corrección del Wildcard SPA en DomoHub
- **Problema:** `domohub/server.js` utilizaba una regla catch-all `app.get('*')` que devolvía el `index.html` con código **HTTP 200 OK** ante cualquier URL inexistente, ocasionando que el informe Red Team catalogara la presencia de paneles administrativos como `/admin`, `/dashboard` o `/swagger-ui.html`.
- **Remediación:** Se eliminó el wildcard general y se limitó la entrega del frontend web estrictamente a `app.get('/')`, seguido de un manejador de ruta no encontrada que responde con **HTTP 404 Not Found**.

### 🛡️ SEC-09: Actualización de Dependencias con CVEs (Express ^4.21.2)
- **Problema:** Manifiestos `package.json` utilizaban `express@4.18.2` y `4.19.2`, asociadas a vulnerabilidades conocidas de denegación de servicio (DoS) y bypass de enrutamiento en dependencias transitivas (`path-to-regexp`, `body-parser`, `serve-static`).
- **Remediación:** Se promovieron todas las dependencias a `express: ^4.21.2` en `cveradar`, `dashboard`, `domohub` y `omnivision`.

### 🛡️ SEC-10: Capacidad de Red Syslog-ng (Control CIS-09)
- **Problema:** El demonio `balabit/syslog-ng` en entornos Linux con Docker sin privilegios podía encontrar restricciones al enlazar el puerto estándar privilegiado 514 (UDP/TCP).
- **Remediación:** Se añadió la directiva `cap_add: [NET_BIND_SERVICE]` al servicio `syslog-engine` en `docker-compose.yml`. Se documentó la configuración de RouterOS para la remisión activa de eventos `critical`, `error`, `warning`, `info` y `account`.

---

## 🧪 4. Verificación y Pruebas Realizadas

1. **Prueba de Autenticación en Endpoints Sensibles:**
   ```bash
   # Debe responder 401 Unauthorized
   curl -i -X POST http://localhost:8080/api/logs/clear
   curl -i -X POST http://localhost:8080/api/suricata/update-rules
   curl -i http://localhost:8080/api/docker/containers/test/logs
   ```
2. **Prueba de Ocultación de Cabeceras:**
   ```bash
   # Comprobar ausencia de X-Powered-By y presencia de CSP / X-Frame-Options
   curl -I http://localhost/
   curl -I http://localhost:8080/
   curl -I http://localhost:8085/
   curl -I http://localhost:8086/
   ```
3. **Prueba de Bloqueo de Escaneo (.env, .git):**
   ```bash
   # Debe responder 403 Forbidden
   curl -i http://localhost/.env
   curl -i http://localhost:8080/.git/config
   curl -i http://localhost:8085/docker-compose.yml
   ```
4. **Prueba de Rutas Inexistentes en DomoHub:**
   ```bash
   # Debe responder 404 Not Found (no 200 OK)
   curl -i http://localhost:8085/admin
   curl -i http://localhost:8085/swagger-ui.html
   ```

---

## 📁 5. Ficheros Modificados

- `Fase1/cveradar/package.json`
- `Fase1/cveradar/server.js`
- `Fase1/dashboard/package.json`
- `Fase1/dashboard/server.js`
- `Fase1/dashboard/public/app.js`
- `Fase1/domohub/package.json`
- `Fase1/domohub/server.js`
- `Fase1/omnivision/package.json`
- `Fase1/omnivision/server.js`
- `Fase1/docker-compose.yml`
- `Fase1/README.md`
- `Fase1/docs/ARQUITECTURA_TECNICA.md`
- `Fase1/docs/GUIA_USUARIO.md`
- `Fase1/docs/INFORME_REMEDIACION_SEGURIDAD.md`

---

## ✅ 6. Checklist de Cierre

- [x] Middleware global de cabeceras de seguridad HTTP desplegado en los 4 microservicios.
- [x] Cabecera `X-Powered-By` deshabilitada y eliminada.
- [x] Filtro proactivo contra peticiones a archivos ocultos y sensibles implementado.
- [x] Manejador 404 estricto para rutas no encontradas y eliminación de wildcard en DomoHub.
- [x] Middleware `requireAdminAuth` aplicado a endpoints críticos en OmniVision.
- [x] Middleware `requireAdmin` aplicado a exportación de configuración en Dashboard.
- [x] Dependencias de Express actualizadas a `^4.21.2` en todos los servicios.
- [x] Capacidad `NET_BIND_SERVICE` agregada al contenedor `syslog-engine`.
- [x] Documentación técnica (`ARQUITECTURA_TECNICA.md`), manual de usuario (`GUIA_USUARIO.md`) y `README.md` actualizados.
- [x] Informe de auditoría y remediación consolidado en `docs/INFORME_REMEDIACION_SEGURIDAD.md`.
