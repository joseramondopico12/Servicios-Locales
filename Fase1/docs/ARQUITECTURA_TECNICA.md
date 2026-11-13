# 🛠️ Documentación Técnica & Arquitectura del Sistema
## JRDB Local Services Infrastructure Specification (Fase 1)

![Ecosistema JRDB](img/services_banner.jpg)

Este documento detalla la arquitectura técnica, especificación de contenedores, topología de red, protocolos de comunicación, modelos de datos, medidas de hardening y catálogo de APIs del stack de servicios locales **JRDB (Fase 1)**.

---

## 📑 Tabla de Contenidos
1. [Visión General de la Infraestructura](#1-visión-general-de-la-infraestructura)
2. [Matriz de Puertos, Protocolos y Enrutamiento](#2-matriz-de-puertos-protocolos-y-enrutamiento)
3. [Topología de Red & Diagramas de Flujo](#3-topología-de-red--diagramas-de-flujo)
   - [Diagrama de Arquitectura de Contenedores](#diagrama-de-arquitectura-de-contenedores)
   - [Flujo de Ingesta de Seguridad (MikroTik $\rightarrow$ Syslog-ng / Suricata)](#flujo-de-ingesta-de-seguridad-mikrotik--syslog-ng--suricata)
   - [Flujo de Control Domótico Local (Tapo KLAP Protocol)](#flujo-de-control-domótico-local-tapo-klap-protocol)
   - [Flujo de Inteligencia CVE & Pipeline de Audio Siri](#flujo-de-inteligencia-cve--pipeline-de-audio-siri)
   - [Flujo Estandarizado de Healthchecks](#flujo-estandarizado-de-healthchecks)
4. [Especificación Técnica de Contenedores](#4-especificación-técnica-de-contenedores)
   - [Política de Hardening & Recursos](#política-de-hardening--recursos)
   - [Desglose Detallado por Servicio](#desglose-detallado-por-servicio)
5. [Motor de Persistencia (MongoDB 6.0)](#5-motor-de-persistencia-mongodb-60)
   - [Estructura de Bases de Datos y Colecciones](#estructura-de-bases-de-datos-y-colecciones)
   - [Índices TTL & Ciclo de Vida de Logs](#índices-ttl--ciclo-de-vida-de-logs)
   - [Healthcheck & Resiliencia](#healthcheck--resiliencia)
6. [Configuración de Red en Router MikroTik (RouterOS v7)](#6-configuración-de-red-en-router-mikrotik-routeros-v7)
7. [Referencia Completa de APIs REST & WebSockets](#7-referencia-completa-de-apis-rest--websockets)
8. [Procedimientos de Despliegue, Diagnóstico y Backup](#8-procedimientos-de-despliegue-diagnóstico-y-backup)
9. [Interconexión con Fase 2 (`Fase2` / Wazuh + n8n)](#9-interconexión-con-fase-2-fase2--wazuh--n8n)
10. [Auditoría, Hardening & Remediación de Seguridad](#10-auditoría-hardening--remediación-de-seguridad)

---

## 1. Visión General de la Infraestructura

El entorno de la **Fase 1** está orquestado mediante **Docker Compose v2** sobre una red virtual aislada de tipo puente (*bridge network*) denominada `servicios_net`. Integra 8 contenedores especializados con principios de separación de responsabilidades, mínimo privilegio, cuotas de hardware asignadas y monitoreo continuo de disponibilidad:

- **Frontend & Orquestación:** Microservicios en Node.js 18/20 LTS con Express, WebSockets (`ws`) y dashboards SPA en Vanilla HTML5/CSS3/JavaScript con tipografías Inter y JetBrains Mono, optimizados con un diseño ultra-responsivo para pantallas móviles, tablets, ordenadores de escritorio y pantallas de pared 4K / TV (Modo NOC).
- **Seguridad Perimetral & SIEM:** Syslog-ng Open Source Edition (RFC5424), sonda de detección de intrusiones Suricata IDS en modo streaming TZSP, decodificador GeoIP para geolocalización de ataques y protecciones anti-fuerza bruta.
- **Domótica & IoT:** Driver de ingeniería inversa Tapo KLAP (cifrado local de capa de transporte sin dependencia de servidores cloud externos).
- **Inteligencia de Amenazas:** Integración directa con los catálogos en tiempo real de **CISA KEV** y **GitHub Security Advisories API**, con un sintetizador de lenguaje natural para Siri / Atajos de iOS.
- **Base de Datos Central:** MongoDB 6.0 Enterprise/Community con indexación temporal automática (TTL a 90 días) para prevenir el llenado de disco.
- **Sondas de Salud Estandarizadas:** Endpoints nativos `/api/health` supervisados por políticas de healthcheck en Docker Compose.

---

## 2. Matriz de Puertos, Protocolos y Enrutamiento

| Contenedor | Puerto Host | Puerto Contenedor | Protocolo | Servicio / Función | Visibilidad | Sonda de Salud (Healthcheck) |
| :--- | :---: | :---: | :---: | :--- | :--- | :--- |
| `dashboard` | **`80`** | `80` | TCP / HTTP | JRDB Central Operations Hub | LAN / Host | `GET http://127.0.0.1:80/api/health` |
| `syslog-engine` | **`514`** | `514` | UDP & TCP | Ingesta Syslog-ng (MikroTik RouterOS) | Red LAN | *Supervisión por daemon* |
| `omnivision-ui` | **`8080`** | `80` | TCP / HTTP / WS | OmniVision SIEM, Logs & Alertas IDS | LAN / Host | `GET http://127.0.0.1:80/api/health` |
| `suricata-ids` | **`37008`** | `37008` | UDP | Ingesta TZSP Streaming desde Router | Red LAN | *Supervisión por proceso IDS* |
| `db` | *Ninguno* | `27017` | TCP / Mongo | MongoDB Core Persistence Engine | Interno (`servicios_net`) | `mongosh --eval "db.adminCommand('ping')"` |
| `domo-hub` | **`8085`** | `80` | TCP / HTTP | DomoHub Tapo Smart Home Hub | LAN / Host | `GET http://127.0.0.1:80/api/health` |
| `cve-radar` | **`8086`** | `80` | TCP / HTTP | VulnRadar & Endpoint Atajos Siri | LAN / Host | `GET http://127.0.0.1:80/api/health` |
| `stremio-server` | **`11470`** | `11470` | TCP / HTTP | Stremio Local Torrent & Media Engine | LAN / Host | *Escucha TCP HTTP en 11470* |

> [!NOTE]
> El puerto `27017` de MongoDB **no está expuesto al host** por razones de seguridad perimetral. Solo los contenedores pertenecientes a la red interna `servicios_net` pueden comunicarse con él utilizando el nombre de host `DB:27017`.

---

## 3. Topología de Red & Diagramas de Flujo

### Diagrama de Arquitectura de Contenedores

```mermaid
graph TB
    subgraph LAN["Red de Área Local (LAN 192.168.250.0/24)"]
        UserBrowser["Navegador Web / Wallboard NOC (PC / Tablet / TV)"]
        MikroTik["Router MikroTik (192.168.250.1)"]
        AppleDevice["iPhone / Siri (Atajos de Voz iOS)"]
        TapoDevices["Dispositivos Tapo (L530 / P100 / P110)"]
    end

    subgraph Host["Equipo Host (Photon OS / Linux 192.168.250.118)"]
        subgraph BridgeNet["Red Virtual Docker (servicios_net)"]
            
            subgraph WebServices["Servicios Web, Dashboards & Hubs"]
                Dashboard["dashboard (Puerto 80)<br/>Operations Hub & Host Monitor<br/><i>/api/health</i>"]
                Omnivision["omnivision-ui (Puerto 8080)<br/>SIEM, Syslog UI & Alertas IDS<br/><i>/api/health</i>"]
                DomoHub["domo-hub (Puerto 8085)<br/>KLAP Local Engine<br/><i>/api/health</i>"]
                CVERadar["cve-radar (Puerto 8086)<br/>Vulnerability Radar & Siri Engine<br/><i>/api/health</i>"]
                Stremio["stremio-server (Puerto 11470)<br/>Streaming Node"]
            end

            subgraph Ingestion["Motores de Ingesta y Detección"]
                SyslogNG["syslog-engine (Puerto 514 UDP/TCP)<br/>syslog-ng:latest"]
                Suricata["suricata-ids (Puerto 37008 UDP)<br/>Suricata IDS (TZSP Sniffer)"]
            end

            subgraph Database["Capa de Persistencia Interna"]
                MongoDB[("db (MongoDB 6.0)<br/>Puerto interno 27017<br/><i>TTL Index: 90 días</i>")]
            end

        end

        subgraph HostSockets["Interfaces del Sistema Host"]
            DockerSock["/var/run/docker.sock (ro)"]
            HostProc["/proc & /sys (ro)"]
        end
    end

    %% Conexiones de usuario
    UserBrowser -->|HTTP :80| Dashboard
    UserBrowser -->|HTTP :8080 & WS| Omnivision
    UserBrowser -->|HTTP :8085| DomoHub
    UserBrowser -->|HTTP :8086| CVERadar
    UserBrowser -->|HTTP :11470| Stremio

    %% Telemetría de host
    Dashboard -.->|Lectura de métricas CPU/RAM/Disk| HostProc
    Dashboard -.->|Docker API Gestión / Logs| DockerSock

    %% Ingesta MikroTik
    MikroTik -->|Syslog RFC5424 UDP/TCP 514| SyslogNG
    MikroTik -->|TZSP Stream UDP 37008| Suricata

    %% Persistencia
    Dashboard -->|Colección users & settings| MongoDB
    Omnivision -->|Colección logs & alerts| MongoDB
    CVERadar -->|Colección cves (Cache)| MongoDB
    SyslogNG -->|Volumen compartido: router.log| Omnivision
    Suricata -->|Volumen compartido: fast.log| Omnivision

    %% Domótica
    DomoHub <-->|Protocolo KLAP Cifrado Local| TapoDevices

    %% Siri
    AppleDevice -->|GET /api/shortcuts/briefing| CVERadar
```

---

### Flujo de Ingesta de Seguridad (MikroTik $\rightarrow$ Syslog-ng / Suricata)

```mermaid
sequenceDiagram
    autonumber
    participant MK as MikroTik RouterOS (192.168.250.1)
    participant SNG as syslog-engine (syslog-ng:514)
    participant SUR as suricata-ids (TZSP:37008)
    participant VOL as Volúmenes Compartidos (/var/log)
    participant UI as omnivision-ui (Node.js)
    participant WS as Cliente Web / SOC Wallboard

    Note over MK,SNG: Ingesta de Registros del Firewall (RFC5424)
    MK->>SNG: Datagrama Syslog UDP/TCP 514
    SNG->>VOL: Escribe línea normalizada en /var/log/syslog/router.log
    UI->>VOL: Watcher asíncrono sobre router.log
    UI->>WS: Notificación push en tiempo real via WebSocket (/ws/logs)

    Note over MK,SUR: Análisis de Tráfico de Red (TZSP Sniffer)
    MK->>SUR: Packet Sniffer streaming (TZSP UDP 37008)
    SUR->>SUR: Decapsula TZSP, extrae payload y contrasta con firmas ET / Locales
    alt Coincidencia con Firma de Intrusión o Escaneo
        SUR->>VOL: Escribe evento en /var/log/suricata/fast.log
        UI->>VOL: Parser en segundo plano de fast.log
        UI->>WS: Alerta crítica en banner superior (con CVE, IP origen y Severidad)
    end
```

---

### Flujo de Control Domótico Local (Tapo KLAP Protocol)

```mermaid
sequenceDiagram
    autonumber
    participant UI as DomoHub Frontend
    participant Node as DomoHub Server (tapo-client.js)
    participant Tapo as Bombilla Tapo L530 / Enchufe P110

    UI->>Node: POST /api/devices/l530-1/color { hue: 210, sat: 80, brightness: 90 }
    Note over Node,Tapo: Handshake y Negociación Criptográfica KLAP
    Node->>Tapo: Petición de Handshake (Local Seed)
    Tapo-->>Node: Respuesta con Server Seed
    Node->>Node: Deriva clave de sesión (AES-CBC + HMAC-SHA256)
    Node->>Tapo: Payload cifrado (set_device_info con parámetros de iluminación)
    Tapo-->>Node: Respuesta cifrada OK (status 0)
    Node-->>UI: 200 OK { success: true }
```

---

### Flujo de Inteligencia CVE & Pipeline de Audio Siri

```mermaid
sequenceDiagram
    autonumber
    participant Siri as iPhone / Atajos iOS (Voz)
    participant CR as cve-radar (Node.js :8086)
    participant CISA as CISA KEV Catalog
    participant GHSA as GitHub Security Advisories
    participant MDB as MongoDB (cve_radar)

    Note over CR,GHSA: Sincronización Programada (Con Cooldown de 30s)
    CR->>CISA: Descarga known_exploited_vulnerabilities.json
    CR->>GHSA: Consulta avisos críticos recientes
    CR->>CR: Correlaciona con Watchlist (MikroTik, Linux, Docker, Node.js...)
    CR->>MDB: Actualiza colección 'cves' con puntuación CVSS 3.1 y tags

    Note over Siri,CR: Solicitud de Boletín Diario
    Siri->>CR: GET /api/shortcuts/briefing?days=7
    CR->>MDB: Consulta vulnerabilidades filtradas de la última semana
    CR->>CR: Ejecuta generateHumanizedSiriSpeech() con saludo dinámico
    CR-->>Siri: "Buenas tardes, Administrador. Aquí tienes tu boletín..."
    Siri->>Siri: Síntesis de voz (Text-To-Speech) reproduce el audio
```

---

### Flujo Estandarizado de Healthchecks

```mermaid
sequenceDiagram
    autonumber
    participant Daemon as Docker Daemon (Host)
    participant Wget as Contenedor Interno (wget)
    participant App as Microservicio Node.js (Puerto 80)
    participant DB as MongoDB (Puerto 27017)

    loop Cada 30 Segundos
        Daemon->>Wget: Ejecuta CMD-SHELL: wget -q --spider http://127.0.0.1:80/api/health
        Wget->>App: GET /api/health
        App-->>Wget: 200 OK { status: "ok", service: "...", uptime: 12480 }
        Wget-->>Daemon: Código de salida 0
        Daemon->>Daemon: Actualiza contenedor a estado "healthy"
    end

    loop Verificación MongoDB (Cada 10s)
        Daemon->>DB: Ejecuta CMD: mongosh --quiet --eval "db.adminCommand('ping')"
        DB-->>Daemon: { ok: 1 } (Código de salida 0)
        Daemon->>Daemon: Marca base de datos como "healthy"
    end
```

---

## 4. Especificación Técnica de Contenedores

### Política de Hardening & Recursos

Cada contenedor implementa directivas de producción estrictas en `docker-compose.yml` y a nivel de código de aplicación:
- **`security_opt: - no-new-privileges:true`**: Bloquea la elevación de privilegios mediante binarios setuid/setgid tanto en los servicios web como en el motor de detección de intrusiones Suricata.
- **Cabeceras de Seguridad HTTP Globales (OWASP / CIS):** Todos los servicios Node.js implementan un middleware unificado que inyecta:
  - `Content-Security-Policy`: Directivas estrictas permitiendo scripts locales, WebSockets y CDNs autorizadas, bloqueando ataques de Cross-Site Scripting (XSS) e iframe injection.
  - `X-Frame-Options: SAMEORIGIN`: Prevención rigurosa de ataques de Clickjacking.
  - `X-Content-Type-Options: nosniff`: Prevención de MIME-sniffing.
  - `Referrer-Policy: strict-origin-when-cross-origin`: Mitigación de fuga de datos en navegación cruzada.
  - `X-XSS-Protection: 1; mode=block`: Activación del filtro XSS heredado para navegadores compatibles.
  - `Permissions-Policy`: Restricción de capacidades del dispositivo (`camera=()`, `microphone=()`, `geolocation=()`, `payment=()`).
  - `Cross-Origin-Opener-Policy: same-origin`: Aislamiento de contexto de navegación frente a ventanas emergentes.
- **Ocultación de Huella Tecnológica (Anti-Fingerprinting):**
  - Desactivación nativa en Express mediante `app.disable('x-powered-by')`.
  - Eliminación forzada de la cabecera `X-Powered-By` en el middleware global (`res.removeHeader('X-Powered-By')`), evitando que escáneres identifiquen la pila tecnológica (Node.js/Express) en los puertos 80, 8080, 8085 y 8086.
- **Bloqueo Proactivo de Escaneos y Ficheros Sensibles:**
  - Middleware de inspección de rutas que intercepta de forma estricta cualquier intento de acceso a ficheros ocultos o confidenciales (`/.env*`, `/.git*`, `/.svn*`, `*.conf`, `*.bak`, `docker*`), respondiendo inmediatamente con **HTTP 403 Forbidden**.
  - Intercepción proactiva de rutas de reconocimiento automatizado (`/swagger*`, `/actuator*`, `/api-docs*`, `/wp-*`) respondiendo con **HTTP 404 Not Found**.
  - Configuración estricta de `dotfiles: 'deny'` en el servicio de archivos estáticos de Express.
- **Control de Acceso y Autorización Reforzada (RBAC):**
  - En OmniVision (`omnivision-ui`): requerimiento mandatorio de `requireAdminAuth` en endpoints de alto impacto: vaciado de evidencia Syslog (`/api/logs/clear`), consulta de logs Docker del host (`/api/docker/containers/:id/logs`), actualización de reglas IDS (`/api/suricata/update-rules`), inyección de alertas de prueba (`/api/test-alert`), y modificación de configuración (`/api/settings`, `/api/system/remote-host`).
  - En Dashboard (`dashboard`): requerimiento de rol de administrador (`requireAdmin`) en la descarga/exportación de copias de seguridad (`/api/settings/export`) mediante token de sesión (`?token=...`), y `requireAuth` en la consulta de ajustes del sistema (`/api/settings`).
- **Protección contra Fuerza Bruta:** Rate-limiting activo en el acceso de administración de OmniVision (5 intentos con bloqueo de 60s por IP) y comparación criptográfica de claves en tiempo constante (`crypto.timingSafeEqual`).
- **Remediación de Dependencias Críticas (CVEs):** Actualización estricta de `express` a la versión `^4.21.2` en todos los proyectos (`cveradar`, `dashboard`, `domohub`, `omnivision`), mitigando vulnerabilidades conocidas en `path-to-regexp`, `body-parser` y `serve-static`.
- **Privilegios de Red en Syslog (CIS-09):** Incorporación de la capability Linux `NET_BIND_SERVICE` en el contenedor `syslog-engine` de `docker-compose.yml` para garantizar que el proceso pueda enlazar el puerto estándar 514 (UDP/TCP) de forma confiable.
- **Sanitización de Entradas en el Proxy Docker:** Validación exhaustiva con regex (`/^[a-zA-Z0-9_\-\.]+$/`) para identificadores de contenedores y archivos de backup, con codificación de parámetros (`encodeURIComponent`) y acotamiento del número de líneas de log solicitadas (1 a 2000).
- **Límites de Carga Útil en APIs:** Parsers de Express configurados con topes de tamaño (`1mb` / `2mb`) para mitigar ataques de agotamiento de memoria.
- **Límites de Hardware (`mem_limit` y `cpus`)**: Asignación de memoria física estricta junto a `NODE_OPTIONS=--max-old-space-size=...` en concordancia con el límite de Docker para garantizar la estabilidad del host.
- **Rotación de Logs (`json-file`)**: Límite estricto `max-size: "10m"` y `max-file: "3"` por contenedor para evitar la saturación inadvertida del disco duro.
- **Acceso de Solo Lectura (`:ro`)**: Montajes sensibles del sistema (`/proc`, `/sys`, `/etc/localtime`, `/var/run/docker.sock`) restringidos a solo lectura en los contenedores donde no se requiera mutación.

---

### Desglose Detallado por Servicio

#### 1. `dashboard` (JRDB Operations Hub)
- **Imagen:** `jrdb_dashboard:latest` (construida localmente desde `./dashboard`).
- **Contenedor:** `dashboard` (aliases: `jrdb_central_dashboard`).
- **Límites:** `mem_limit: 512m`, `cpus: 1.0`.
- **Entorno:** `PORT=80`, `NODE_OPTIONS=--max-old-space-size=384`, `MONGO_URL=mongodb://DB:27017/jrdb_dashboard`, `TZ=Europe/Madrid`.
- **Healthcheck:** `wget -q --spider http://127.0.0.1:80/api/health || exit 1` (intervalo 30s, timeout 5s, 3 reintentos).
- **Montajes:**
  - `/var/run/docker.sock:/var/run/docker.sock:ro` (Lectura del daemon Docker).
  - `/proc:/host/proc:ro` y `/sys:/host/sys:ro` (Lectura de telemetría de hardware real del host).
  - `./dashboard/data:/app/data` (Persistencia de configuración local y usuarios).
  - `/etc/localtime:/etc/localtime:ro` (Sincronización horaria).

#### 2. `syslog-engine` (Syslog-ng Daemon)
- **Imagen:** `balabit/syslog-ng:latest`.
- **Contenedor:** `Syslog`.
- **Límites:** `mem_limit: 384m`, `cpus: 1.0`.
- **Seguridad:** `cap_add: [NET_BIND_SERVICE]` (enlace a puerto privilegiado 514 en Linux).
- **Puertos:** `514:514/udp`, `514:514/tcp`.
- **Montajes:**
  - `./omnivision/syslog-ng.conf:/etc/syslog-ng/syslog-ng.conf:ro`.
  - `omnivision_logs:/var/log/syslog` (Volumen compartido con OmniVision UI).
  - `/etc/localtime:/etc/localtime:ro`.

#### 3. `omnivision-ui` (SIEM & Syslog Center)
- **Imagen:** `jrdb_omnivision_ui:latest` (construida localmente desde `./omnivision`).
- **Contenedor:** `Omnivision`.
- **Límites:** `mem_limit: 512m`, `cpus: 1.0`.
- **Puertos:** `8080:80`.
- **Entorno:** `PORT=80`, `NODE_OPTIONS=--max-old-space-size=384`, `LOG_FILE=/var/log/syslog/router.log`, `MONGO_URL=mongodb://DB:27017/omnivision`, `SURICATA_CONTAINER_NAME=Suricata_IDS`, `ADMIN_PASSWORD`, `TZ=Europe/Madrid`.
- **Healthcheck:** `wget -q --spider http://127.0.0.1:80/api/health || exit 1`.
- **Montajes:**
  - `omnivision_logs:/var/log/syslog`.
  - `omnivision_suricata_logs:/var/log/suricata:ro`.
  - `./omnivision/suricata/rules:/var/lib/suricata/rules:ro`.
  - `/var/run/docker.sock:/var/run/docker.sock:ro` (Control de reinicio del motor IDS).
  - `/etc/localtime:/etc/localtime:ro`.

#### 4. `suricata-ids` (Intrusion Detection System)
- **Imagen:** `jasonish/suricata:latest`.
- **Contenedor:** `Suricata_IDS`.
- **Límites:** `mem_limit: 1024m`, `cpus: 2.0`.
- **Seguridad:** `security_opt: [no-new-privileges:true]`, `cap_add: [NET_ADMIN, NET_RAW, SYS_NICE]`.
- **Puertos:** `37008:37008/udp` (Ingesta de paquetes TZSP duplicados por RouterOS).
- **Entorno:** `SURICATA_OPTIONS=-c /etc/suricata/suricata.yaml -i eth0`.
- **Montajes:**
  - `./omnivision/suricata/suricata.yaml:/etc/suricata/suricata.yaml`.
  - `./omnivision/suricata/rules:/var/lib/suricata/rules`.
  - `omnivision_suricata_logs:/var/log/suricata`.
  - `/etc/localtime:/etc/localtime:ro`.

#### 5. `db` (MongoDB 6.0)
- **Imagen:** `mongo:6.0`.
- **Contenedor:** `DB`.
- **Límites:** `mem_limit: 768m`, `cpus: 1.5`.
- **Puertos:** *Ninguno expuesto externamente* (accesible en `DB:27017` dentro de `servicios_net`).
- **Volúmenes:** `omnivision_mongo_data:/data/db`.
- **Healthcheck:**
  ```yaml
  test: ["CMD", "mongosh", "--quiet", "--eval", "db.adminCommand('ping')"]
  interval: 10s
  timeout: 5s
  retries: 5
  start_period: 15s
  ```

#### 6. `domo-hub` (Tapo Smart Home Hub)
- **Imagen:** `jrdb_domohub_ui:latest` (construida localmente desde `./domohub`).
- **Contenedor:** `DomoHub`.
- **Límites:** `mem_limit: 384m`, `cpus: 0.5`.
- **Puertos:** `8085:80`.
- **Entorno:** `PORT=80`, `NODE_OPTIONS=--max-old-space-size=256`, `TZ=Europe/Madrid`, `TAPO_EMAIL`, `TAPO_PASSWORD`.
- **Healthcheck:** `wget -q --spider http://127.0.0.1:80/api/health || exit 1`.
- **Montajes:**
  - `./domohub/data:/app/data`.
  - `./domohub/public:/app/public`.
  - `./domohub/server.js:/app/server.js`.
  - `./domohub/tapo-client.js:/app/tapo-client.js`.
  - `/etc/localtime:/etc/localtime:ro`.

#### 7. `cve-radar` (VulnRadar & iOS Engine)
- **Imagen:** `jrdb_cve_radar:latest` (construida localmente desde `./cveradar`).
- **Contenedor:** `CVE_Radar`.
- **Límites:** `mem_limit: 768m`, `cpus: 1.0`.
- **Puertos:** `8086:80`.
- **Entorno:** `PORT=80`, `NODE_OPTIONS=--max-old-space-size=512`, `MONGO_URL=mongodb://DB:27017/cve_radar`, `USER_NAME`, `TZ=Europe/Madrid`.
- **Healthcheck:** `wget -q --spider http://127.0.0.1:80/api/health || exit 1`.
- **Montajes:**
  - `./cveradar/data:/app/data`.
  - `/etc/localtime:/etc/localtime:ro`.

#### 8. `stremio-server` (Streaming Engine)
- **Imagen:** `stremio/server:latest`.
- **Contenedor:** `Stremio`.
- **Límites:** `mem_limit: 1024m`, `cpus: 2.0`.
- **Puertos:** `11470:11470`.
- **Entorno:** `HOSTNAME=0.0.0.0`, `SERVER_PORT=11470`, `NO_CORS=1`, `CORS_ORIGINS=*`.
- **Montajes:** `./stremio-cache:/root/.stremio-server`.

---

## 5. Motor de Persistencia (MongoDB 6.0)

### Estructura de Bases de Datos y Colecciones

1. **`jrdb_dashboard`**:
   - `users`: Cuentas de operadores y administradores, passwords hasheadas mediante SHA-256 con salt dinámico y roles de privilegios (`admin`, `reader`).
   - `settings`: Configuración de nodos remotos, objetivos watchdog de ping y preferencias visuales del dashboard.

2. **`omnivision`**:
   - `logs`: Eventos de firewall procesados, parseados desde Syslog (IP origen/destino, puerto, acción `ALLOW`/`DROP`, protocolo, país GeoIP).
   - `alerts`: Alertas generadas por el motor de detección de intrusiones Suricata IDS.

3. **`cve_radar`**:
   - `cves`: Catálogo de vulnerabilidades normalizadas con metadata de riesgo (CVSS 3.1, indicador CISA KEV, software afectado).

### Índices TTL & Ciclo de Vida de Logs
Para evitar que el volumen de la base de datos agote el espacio disponible en disco del anfitrión, OmniVision inicializa un índice TTL en el arranque:
```javascript
logsCollection.createIndex({ "createdAt": 1 }, { expireAfterSeconds: 7776000 });
```
Esto garantiza la eliminación automática en segundo plano de cualquier registro de red que supere los **90 días de antigüedad** sin requerir tareas cron manuales.

---

## 6. Configuración de Red en Router MikroTik (RouterOS v7)

Para alimentar el stack Docker con telemetría en tiempo real desde el router perimetral MikroTik en la red `192.168.250.0/24` hacia el servidor host `192.168.250.118`:

```routeros
# ==============================================================================
# 1. CONFIGURACIÓN DEL SERVIDOR REMOTO SYSLOG (OMNIVISION)
# ==============================================================================
/system logging action
add name="docker-omnivision" target=remote remote=192.168.250.118 remote-port=514 \
    src-address=192.168.250.1 bsd-syslog=yes syslog-facility=daemon syslog-severity=auto

# Enviar eventos de firewall y advertencias críticas del sistema (Recomendación CIS-09)
/system logging
add action=docker-omnivision topics=firewall
add action=docker-omnivision topics=critical
add action=docker-omnivision topics=error
add action=docker-omnivision topics=warning
add action=docker-omnivision topics=info
add action=docker-omnivision topics=account

# ==============================================================================
# 2. CONFIGURACIÓN DEL PACKET STREAMING TZSP (SURICATA IDS)
# ==============================================================================
/tool sniffer
set streaming-enabled=yes streaming-server=192.168.250.118:37008 filter-interface=ether1
/tool sniffer start
```

---

## 7. Referencia Completa de APIs REST & WebSockets

### A. JRDB Operations Hub (`:80`)
- `GET /api/health`: Endpoint estandarizado de comprobación de salud del servicio (retorna `status: "ok"`, `service: "jrdb-central-dashboard"`, `uptime`).
- `GET /api/metrics`: Retorna métricas en vivo de CPU, RAM, Network I/O y Disk en formato JSON.
- `GET /api/containers`: Lista de contenedores en ejecución con uptime, consumo y mapeo de puertos.
- `POST /api/containers/:id/restart`: Reinicia el contenedor especificado (requiere token admin y sanitización regex de ID).
- `POST /api/containers/:id/stop`: Detiene el contenedor.
- `POST /api/containers/:id/start`: Inicia el contenedor.
- `GET /api/containers/:id/logs?tail=N`: Devuelve los últimos N registros (acotado entre 1 y 2000) de logs de Docker.
- `POST /api/containers/:id/exec`: Ejecuta un comando dentro del contenedor (consola interactiva).
- `POST /api/auth/login`: Autenticación de usuario con hash seguro.
- `GET /api/auth/me`: Valida token de sesión actual.
- `GET /api/settings`: Consulta de configuración general del sistema (requiere sesión activa con middleware `requireAuth`).
- `POST /api/settings`: Modificación de configuración del Hub (requiere rol de administrador con `requireAdmin`).
- `GET /api/settings/export`: Exportación descargable de la configuración y ajustes (requiere rol `requireAdmin` y token de autenticación válido vía query param o header).
- `POST /api/settings/import`: Importación de copias de seguridad de ajustes (requiere `requireAdmin`).
- `POST /api/database/backup`: Genera un volcado JSON comprimido de la base de datos MongoDB (requiere `requireAdmin`).
- `GET /api/database/backups/:filename`: Descarga segura del archivo de backup (validación estricta de nombre de archivo contra path traversal).
- `DELETE /api/database/backups/:filename`: Elimina el archivo de backup indicado (requiere `requireAdmin`).

### B. OmniVision SIEM (`:8080`)
- `GET /api/health`: Endpoint estandarizado de salud (`status: "ok"`, `service: "jrdb_omnivision_ui"`, `uptime`).
- `WS /ws/logs`: Conexión WebSocket para streaming bidireccional de registros Syslog y alertas IDS en tiempo real.
- `POST /api/login`: Autenticación de administrador con protección de rate-limiting (máximo 5 intentos, bloqueo temporal de 60s por IP) y token de sesión TTL (24 horas).
- `POST /api/logs/clear`: Vaciado y truncado físico del archivo de registros Syslog `router.log` (protegido estrictamente con middleware `requireAdminAuth` para prevenir alteración de evidencias forenses).
- `GET /api/docker/containers/:id/logs`: Consulta segura de logs de contenedores Docker del host (protegido con `requireAdminAuth` y validación regex de identificador).
- `POST /api/docker/containers/:id/restart`: Reinicio seguro de contenedor (requiere `requireAdminAuth`).
- `POST /api/settings`: Actualización de parámetros y filtros de OmniVision (protegido con `requireAdminAuth`).
- `POST /api/suricata/update-rules`: Descarga y compilación manual de reglas IDS de Suricata (protegido con `requireAdminAuth`).
- `POST /api/test-alert`: Dispara una alerta de prueba de Suricata para validar los componentes de la interfaz (protegido con `requireAdminAuth`).
- `POST /api/system/remote-host`: Configuración de URL y nodo remoto alternativo (protegido con `requireAdminAuth`).

### C. DomoHub Tapo (`:8085`)
- `GET /api/health`: Retorna estado del microservicio, recuento de dispositivos y verificación de credenciales locales configuradas.
- `GET /`: Servidor de aplicación SPA web. Cualquier ruta no coincidente responde con **HTTP 404 Not Found**, eliminando falsos positivos en escáneres de seguridad hacia `/admin`, `/swagger`, etc.
- `GET /api/devices`: Lista de bombillas y enchufes con su estado de conexión local.
- `POST /api/devices/:id/toggle`: Alterna el estado (On / Off).
- `POST /api/devices/:id/color`: Modifica el color RGB o balance térmico de una bombilla L530:
  ```json
  { "hue": 120, "saturation": 100, "brightness": 75 }
  ```
- `POST /api/devices/:id/brightness`: Ajusta el brillo porcentual (1 - 100).
- `POST /api/scenes/:name`: Dispara una escena preconfigurada (*Cine*, *Lectura*, *Buenas Noches*, *Trabajo*).

### D. VulnRadar / CVE Radar (`:8086`)
- `GET /api/health`: Retorna estado del servicio, total de CVEs en memoria y marca de tiempo de la última sincronización.
- `GET /api/shortcuts/briefing`:
  - `?days=7`: Resumen de la última semana (por defecto).
  - `?format=json`: Respuesta estructurada para scripts y widgets.
  - `?format=text`: Texto plano optimizado para síntesis de voz en Siri.
- `GET /api/shortcuts/today`: Top 10 de vulnerabilidades para widgets de iOS.
- `GET /feed.xml`: Canal de noticias en formato RSS estándar.
- `POST /api/sync`: Dispara la sincronización con los feeds externos (protegido con mutex `isSyncing` y cooldown de 30 segundos).

---

## 8. Procedimientos de Despliegue, Diagnóstico y Backup

### Despliegue Limpio del Stack
```bash
# 1. Situarse en la carpeta de Fase 1
cd D:/Desarrollo/Servicios-Locales/Fase1

# 2. Configurar variables de entorno desde la plantilla
cp .env.example .env

# 3. Compilar y desplegar contenedores en segundo plano
docker compose up -d --build

# 4. Verificar que todos los servicios reporten 'healthy'
docker compose ps
```

### Inspección de Registros y Diagnóstico
```bash
# Ver logs en vivo de todo el stack
docker compose logs -f

# Inspeccionar logs de un servicio específico
docker compose logs -f omnivision-ui
docker compose logs -f suricata-ids

# Verificar sondas de salud de cada servicio
curl -s http://localhost:80/api/health
curl -s http://localhost:8080/api/health
curl -s http://localhost:8085/api/health
curl -s http://localhost:8086/api/health
```

### Gestión de Backups
1. Accede al **Operations Hub** en `http://localhost:80`.
2. Pulsa en el botón **Backups DB** en la barra superior.
3. Haz clic en **Generar Backup Ahora**. El sistema creará un volcado JSON en `./dashboard/data/backups/`.
4. Descarga el archivo para guardarlo en un medio seguro fuera del anfitrión.

---

## 9. Interconexión con Fase 2 (`Fase2` / Wazuh + n8n)

En el directorio hermano `../Fase2` reside la suite corporativa de detección avanzada y automatización SOAR:
- **Wazuh Indexer (OpenSearch)** en el puerto `9200`.
- **Wazuh Manager** en el puerto `1514/1515` e ingesta Syslog alternativa en `15140`.
- **Wazuh Dashboard** en el puerto `8443` (HTTPS con certificados TLS).
- **n8n Automation Engine** en el puerto `5678` (HTTP).

Ambos stacks han sido concebidos para convivir de manera armónica en el mismo anfitrión sin conflictos de puertos ni colisión de volúmenes. Para desplegar y gestionar la Fase 2, consulta la [Guía de Despliegue de Fase 2](../Fase2/GUIA_DESPLIEGUE.md).

---

## 10. Auditoría, Hardening & Remediación de Seguridad

Para un análisis exhaustivo de las vulnerabilidades mitigadas, auditorías Red Team / Blue Team y pruebas de verificación técnica, consulte:
- 📄 **[Informe Completo de Remediación de Seguridad (docs/INFORME_REMEDIACION_SEGURIDAD.md)](INFORME_REMEDIACION_SEGURIDAD.md)**: Detalle técnico de todos los hallazgos (endpoints securizados con `requireAdminAuth`, cabeceras CSP/OWASP, bloqueo de escaneos a `.env`/`.git`, actualización de Express a `^4.21.2` y capacidades de red de Syslog).
- 📋 **[Registro y Seguimiento de Issue de Seguridad (docs/ISSUE_REMEDIACION_SEGURIDAD.md)](ISSUE_REMEDIACION_SEGURIDAD.md)**: Seguimiento estructurado del ciclo de vida del issue de seguridad para control de versiones y auditorías de cumplimiento.

---
*Especificación técnica actualizada para la infraestructura JRDB Local Services.*
