# 🚀 JRDB Local Services & Homelab Ecosystem (Fase 1)

![JRDB Local Services Banner](docs/img/services_banner.jpg)

<p align="center">
  <img src="https://img.shields.io/badge/Docker_Compose-v2.x-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Compose" />
  <img src="https://img.shields.io/badge/Node.js-18%2F20_LTS-339933?style=for-the-badge&logo=node.js&logoColor=white" alt="Node.js" />
  <img src="https://img.shields.io/badge/MongoDB-6.0-47A248?style=for-the-badge&logo=mongodb&logoColor=white" alt="MongoDB" />
  <img src="https://img.shields.io/badge/Suricata_IDS-7.x-CC0000?style=for-the-badge&logo=security&logoColor=white" alt="Suricata IDS" />
  <img src="https://img.shields.io/badge/MikroTik-RouterOS_v7-00457C?style=for-the-badge&logo=mikrotik&logoColor=white" alt="MikroTik" />
  <img src="https://img.shields.io/badge/Status-Production_Ready-success?style=for-the-badge" alt="Status" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License" />
</p>

---

## 🌟 Resumen del Proyecto

**JRDB Local Services (Fase 1)** es una suite integral de infraestructura, telemetría y ciberseguridad para entornos locales (*Homelab* / *Small Office*). Integra en un único stack desacoplado y orquestado con **Docker Compose**:

1. **Reverse Proxy TLS Local (`reverse-proxy` — Caddy :80/:443/:8443):** Terminación HTTPS local automática (`tls internal`) con redirección `80 -> 443` y cabecera `Strict-Transport-Security`, eliminando el tráfico HTTP en claro.
2. **Docker Socket Proxy (`docker-socket-proxy` — Red interna aislada):** Aísla `/var/run/docker.sock` con mínimo privilegio (`EXEC=0`, `BUILD=0`, `IMAGES=0`, `POST=0` por defecto).
3. **Centro de Control & Monitor de Host (`dashboard` — interno :3000 vía HTTPS :443):** Monitoreo de telemetría de hardware (CPU, RAM, Red I/O, Disco), lanzador de aplicaciones, copias de seguridad reales de MongoDB en `.tar.gz` verificadas con cabecera gzip y sesiones con cookies `HttpOnly` + revocación `tokenVersion`.
4. **SIEM & Centro de Logs OmniVision (`omnivision-ui` — interno :8080 vía HTTPS :8443 & Syslog :514):** Ingesta Syslog en tiempo real desde routers MikroTik y detección de intrusiones con motor **Suricata IDS** vía *TZSP packet streaming*, geolocalización GeoIP, banner de alertas IDS y filtro estructurado `clave=valor`.
5. **Sidecar `suricata-updater` (perfil `ids-updater`):** Actualización aislada de firmas Suricata sin otorgar `docker exec` a la UI web.
6. **Streaming Multimedia Stremio (Puerto 11470):** Servidor local de caché de streaming acelerado.
7. **Motor de Datos Central (MongoDB 6.0):** Persistencia interna con rotación automática mediante índices TTL a 90 días.

---

## 📋 Catálogo de Servicios y Mapeo de Puertos

| Servicio | Puerto Host | Puerto Interno | Protocolo | Descripción | URL Directa | Endpoint de Salud |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| **Reverse Proxy (Caddy)** | `80`, `443`, `8443` | `80`, `443`, `8443` | HTTPS / WSS | Terminación TLS local para Dashboard (`:443`) y OmniVision (`:8443`) | [https://localhost](https://localhost) | `caddy version` |
| **Docker Socket Proxy** | *Ninguno* | `2375` | HTTP interno | Aislamiento de `/var/run/docker.sock` (`EXEC=0`) en `docker_proxy_net` | *Red Interna* | `GET /_ping` |
| **JRDB Operations Hub** | *vía Caddy `:443`* | `3000` | HTTP interno | Panel principal, monitor de host, backups MongoDB reales y lanzador | [https://localhost](https://localhost) | `GET /api/health` |
| **OmniVision SIEM Hub** | *vía Caddy `:8443`* | `8080` | HTTP / WS interno | Visualizador Syslog MikroTik, mapa GeoIP y alertas Suricata | [https://localhost:8443](https://localhost:8443) | `GET /api/health` |
| **Syslog Ingestion Engine** | `514` | `514` | UDP / TCP | Receptor Syslog-ng RFC5424 (permisos de grupo `1000` / `0660`) | `syslog://<IP_HOST>:514` | `syslog-ng-ctl stats` |
| **Suricata IDS Engine** | `37008` | `37008` | UDP | Ingesta de paquetes duplicados (TZSP) desde MikroTik | `tzsp://<IP_HOST>:37008` | `pidof suricata` |
| **Stremio Engine** | `11470` | `11470` | HTTP | Servidor multimedia y acelerador de streaming | [http://localhost:11470](http://localhost:11470) | `GET /stats.json` |
| **MongoDB Core (DB)** | *Ninguno* | `27017` | TCP | Base de datos persistente (aislada en red interna `servicios_net`) | *Red Interna Docker* | `mongosh admin ping` |

---

## 🏛️ Arquitectura General del Sistema

```mermaid
graph TD
    subgraph LAN["Red Local Doméstica / Oficina (192.168.1.0/24)"]
        MikroTik["Router MikroTik (192.168.1.1)"]
        Clients["Navegadores & Tablets"]
    end

    subgraph Host["Servidor Anfitrión Docker"]
        subgraph Net["Red Docker Virtual (servicios_net)"]
            Proxy["Caddy Reverse Proxy<br/>HTTPS :443 / :8443"]
            Hub["Operations Hub (:3000)<br/><i>USER node · /api/health</i>"]
            Omni["OmniVision SIEM (:8080)<br/><i>USER node · /api/health</i>"]
            Syslog["Syslog-ng Engine (:514)"]
            Suri["Suricata IDS (:37008)"]
            Strem["Stremio Server (:11470)"]
            Mongo[("MongoDB 6.0 (:27017)<br/><i>healthcheck: mongosh ping</i>")]
        end
        subgraph SockNet["Red Interna (docker_proxy_net)"]
            SockProxy["docker-socket-proxy<br/>EXEC=0 · :2375"]
        end
    end

    MikroTik -->|Syslog RFC5424 UDP/TCP :514| Syslog
    MikroTik -->|TZSP Stream UDP :37008| Suri
    Syslog -->|router.log 0660| Omni
    Suri -->|fast.log ro| Omni
    Clients -->|HTTPS :443| Proxy
    Clients -->|HTTPS/WSS :8443| Proxy
    Proxy --> Hub
    Proxy --> Omni
    Clients -->|HTTP :11470| Strem
    Hub -->|Lectura segura| SockProxy
    Omni -->|Lectura segura| SockProxy
    Hub -->|Persistencia & Backups| Mongo
    Omni -->|Logs & Alertas| Mongo
```

---

## 📸 Galería Visual del Ecosistema

### 1. JRDB Central Operations Hub & Monitor (Puerto 80)
Supervisión continua del equipo anfitrión (CPU, RAM, Rendimiento de Red y Disco en tiempo real), lanzador de servicios, alternador de host (Local vs VM Remota) y consola de gestión Docker completa (restart, stop, start, logs interactivos y exec). Diseño ultra-responsivo apto para modo NOC / Wallboard.

![Operations Hub Preview](docs/img/dashboard_preview.jpg)

---

### 2. OmniVision Syslog & Suricata SIEM Center (Puerto 8080)
Centro de auditoría y ciberseguridad con streaming por WebSockets de los eventos del firewall MikroTik, mapa mundial interactivo GeoIP de procedencia del tráfico, rate-limiting contra ataques de fuerza bruta en inicio de sesión y detección en tiempo real con motor de reglas Suricata IDS.

![OmniVision SIEM Preview](docs/img/omnivision_preview.jpg)

---

## ⚡ Guía de Despliegue Rápido

### Requisitos Previos
- **Docker Engine 24.0+** y **Docker Compose v2.0+** instalados en el host (Linux Photon OS / Debian / Ubuntu, o Windows con WSL2).
- Puertos disponibles en el host: `80`, `443`, `8443`, `11470`, `514` (UDP/TCP) y `37008` (UDP).

### Paso 1: Configurar Variables de Entorno
Copia la plantilla `.env.example` como `.env` y personaliza los parámetros del entorno:
```bash
# En Linux / macOS / Git Bash:
cp .env.example .env

# En Windows PowerShell:
Copy-Item .env.example .env
```

Configura en `.env` (ver lista completa en `.env.example`):
- `ADMIN_DEFAULT_PASSWORD`: Contraseña inicial obligatoria (mínimo 12 caracteres) para `admin` en el Dashboard.
- `OMNIVISION_ADMIN_PASSWORD`: Contraseña obligatoria (mínimo 12 caracteres) para OmniVision.
- `AUTH_SECRET`: Secreto criptográfico aleatorio (32+ caracteres) para firma de cookies `HttpOnly`.
- `ROUTER_IP` y `REMOTE_ALLOWED_HOSTS`: IP del router (`192.168.1.1`) y lista blanca de hosts remotos permitidos.

### Pruebas Automatizadas y Actualización de Firmas Suricata
```bash
# Ejecutar tests unitarios de seguridad, SSRF y validación (Node 20+)
node --test shared/tests/*.test.js

# Actualizar firmas Suricata mediante sidecar aislado (sin docker exec en UI)
docker compose --profile ids-updater run --rm suricata-updater
```

### Paso 2: Desplegar y Compilar los Contenedores
```bash
docker compose up -d --build
```

### Paso 3: Verificar el Estado de Salud (Healthchecks)
```bash
docker compose ps
```
Todos los contenedores deben figurar con estado `Up (healthy)`.

### Paso 4: Acceder a la Interfaz
Abre tu navegador web y dirígete a:
```text
http://localhost
```
*(O accede desde otro dispositivo de la red LAN mediante `http://<IP_DEL_SERVIDOR>`)*.

---

## 📚 Documentación Detallada

Para consultar la información técnica y funcional completa, revisa las guías especializadas:

- 📘 **[Manual de Usuario y Operación Cotidiana (docs/GUIA_USUARIO.md)](docs/GUIA_USUARIO.md)**  
  Manual didáctico para la operación cotidiana: navegación visual, interpretación de métricas, modo NOC/Wallboard de pantalla completa, escenas domóticas, configuración paso a paso del **Atajo de Siri en iOS** y resolución de dudas comunes.

- 🛠️ **[Manual Técnico, Arquitectura y APIs (docs/ARQUITECTURA_TECNICA.md)](docs/ARQUITECTURA_TECNICA.md)**  
  Especificación de arquitectura para administradores y desarrolladores: diagramas de secuencia, especificación de contenedores y límites de hardware, políticas de seguridad y sanitización, comandos de configuración para RouterOS v7, modelo de datos MongoDB con índices TTL, y catálogo completo de APIs REST y WebSockets.

- 🔒 **[Informe de Remediación de Seguridad v1.0 (docs/INFORME_REMEDIACION_SEGURIDAD.md)](docs/INFORME_REMEDIACION_SEGURIDAD.md)**  
  Informe detallado de auditoría Blue Team & Red Team con todas las vulnerabilidades identificadas y medidas de mitigación aplicadas en endpoints, cabeceras, dependencias y telemetría.

- 📋 **[Registro de Issue de Seguridad (docs/ISSUE_REMEDIACION_SEGURIDAD.md)](docs/ISSUE_REMEDIACION_SEGURIDAD.md)**  
  Definición y seguimiento estructurado del Issue de seguridad para auditoría, trazabilidad y control de cambios.

- 🧪 **[Fase 2: Stack Avanzado Wazuh SIEM + n8n SOAR (../Fase2/GUIA_DESPLIEGUE.md)](../Fase2/GUIA_DESPLIEGUE.md)**  
  Guía para el despliegue del stack de pruebas y observabilidad avanzada con Wazuh Manager, Indexer (OpenSearch), Dashboard corporativo y flujos SOAR automatizados con IA en n8n.

---

## 🛡️ Seguridad y Buenas Prácticas Implementadas

- **Aislamiento de Privilegios:** Todos los contenedores cuentan con la bandera `security_opt: [no-new-privileges:true]` para impedir escalado mediante binarios setuid.
- **Sondas de Salud Estandarizadas (Healthchecks):** Cada microservicio expone `/api/health` y Docker Compose monitoriza la disponibilidad con políticas estrictas de reintento.
- **Cabeceras de Seguridad HTTP Globales (OWASP / CIS):** Todos los servicios Node.js implementan cabeceras defensivas unificadas:
  - `Content-Security-Policy`: Directivas estrictas para neutralizar inyecciones XSS y ataques de iframing malicioso.
  - `X-Frame-Options: SAMEORIGIN`
  - `X-Content-Type-Options: nosniff`
  - `Referrer-Policy: strict-origin-when-cross-origin`
  - `X-XSS-Protection: 1; mode=block`
  - `Permissions-Policy`: Restricción explícita de APIs sensibles (`camera=()`, `microphone=()`, `geolocation=()`, `payment=()`).
  - `Cross-Origin-Opener-Policy: same-origin`
- **Ocultación de Huella Tecnológica:** Desactivación y eliminación completa de la cabecera `X-Powered-By` en Express (`app.disable('x-powered-by')` y `res.removeHeader`) en todos los microservicios para evitar fingerprinting de servidores y versiones.
- **Bloqueo Proactivo de Escaneos y Ficheros Sensibles:**
  - Middleware de inspección de rutas que intercepta de forma inmediata peticiones a ficheros ocultos y confidenciales (`.env`, `.git`, `.svn`, `*.conf`, `*.bak`, `docker*`) respondiendo con **HTTP 403 Forbidden**.
  - Intercepción de rutas de reconocimiento automatizado (`/swagger*`, `/actuator*`, `/api-docs*`, `/wp-*`) respondiendo con **HTTP 404 Not Found**.
  - Configuración estricta `dotfiles: 'deny'` en el servicio de archivos estáticos de Express.
- **Control de Acceso y Autorización Reforzada (RBAC):**
  - Protección estricta en OmniVision con middleware `requireAdminAuth` en endpoints sensibles: vaciado/eliminación de evidencia Syslog (`/api/logs/clear`), consulta de logs de contenedores Docker del host (`/api/docker/containers/:id/logs`), actualización de reglas IDS (`/api/suricata/update-rules`), inyección de alertas (`/api/test-alert`), y modificación de configuración (`/api/settings`, `/api/system/remote-host`).
  - Protección en Dashboard con `requireAdmin` en exportación de copias de seguridad (`/api/settings/export`) y `requireAuth` en consulta de ajustes (`/api/settings`). Token de autenticación requerido en la descarga de respaldos.
- **Mitigación de Ataques de Fuerza Bruta:** OmniVision implementa rate limiting en `/api/login` (máximo 5 intentos fallidos con bloqueo temporal por IP de 60 segundos) y validación segura en tiempo constante con `crypto.timingSafeEqual`.
- **Actualización de Dependencias contra CVEs:** Actualización de Express a la versión `^4.21.2` en todos los proyectos (`dashboard`, `omnivision`), mitigando vulnerabilidades críticas y altas en parsers (`path-to-regexp`, `body-parser`, `serve-static`).
- **Cumplimiento CIS-09 (Telemetría de Red & Syslog):** Incorporación de la capability Linux `NET_BIND_SERVICE` en el contenedor `syslog-engine` de `docker-compose.yml` para garantizar el enlace confiable en puertos privilegiados (514 UDP/TCP).
- **Sanitización de Entradas en Proxy Docker:** Validación mediante expresiones regulares (`/^[a-zA-Z0-9_\-\.]+$/`) en nombres de contenedores y archivos de backup para neutralizar ataques de *Path Traversal* e inyecciones.
- **Límites de Carga Útil (Payload Limits):** Middlewares de Express configurados con límites de tamaño (`1mb` / `2mb`) para prevenir ataques de denegación de servicio por agotamiento de memoria.
- **Cuotas de Hardware Rigurosas:** Asignación explícita de `mem_limit`, `NODE_OPTIONS` y cuotas de CPU en cada servicio para proteger la estabilidad del host.
- **Protección contra Agotamiento de Disco:** Rotación estricta de registros de Docker (`json-file` limitado a `max-size: 10m` y `max-file: 3`).
- **Indexación Temporal TTL en MongoDB:** Purgado automático en segundo plano de registros de logs que superen los 90 días de antigüedad.
- **Protección de Secretos y Certificados:** Reglas de `.gitignore` estrictas para excluir claves privadas (`.key`, `.pem`, `.pfx`), certificados y archivos `.env`.

---

## 🧰 Comandos Útiles de Mantenimiento

```bash
# Ver registros en tiempo real de todos los servicios
docker compose logs -f

# Ver registros de un servicio específico
docker compose logs -f omnivision-ui
docker compose logs -f dashboard

# Reiniciar un servicio individual
docker compose restart dashboard

# Detener los servicios preservando volúmenes de datos
docker compose down

# Reconstruir imágenes tras cambios de código
docker compose up -d --build

# Monitorear consumo de CPU y memoria en vivo
docker stats
```

---

## 📄 Licencia

Este proyecto está bajo la Licencia **MIT**. Consulta el archivo de licencia para más detalles.
