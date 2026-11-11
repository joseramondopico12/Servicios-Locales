# 🛠️ Documentación Técnica & Arquitectura del Sistema
## JRDB Local Services Infrastructure Specification

![Ecosistema JRDB](img/services_banner.jpg)

Este documento detalla la arquitectura técnica, especificación de contenedores, topología de red, protocolos de comunicación, modelos de datos y medidas de seguridad del stack de servicios locales **JRDB**.

---

## 📑 Tabla de Contenidos
1. [Visión General de la Infraestructura](#1-visión-general-de-la-infraestructura)
2. [Matriz de Puertos, Protocolos y Enrutamiento](#2-matriz-de-puertos-protocolos-y-enrutamiento)
3. [Topología de Red & Diagramas de Flujo](#3-topología-de-red--diagramas-de-flujo)
   - [Diagrama de Arquitectura de Contenedores](#diagrama-de-arquitectura-de-contenedores)
   - [Flujo de Ingesta de Seguridad (MikroTik $\rightarrow$ Syslog-ng / Suricata)](#flujo-de-ingesta-de-seguridad-mikrotik--syslog-ng--suricata)
   - [Flujo de Control Domótico Local (Tapo KLAP Protocol)](#flujo-de-control-domótico-local-tapo-klap-protocol)
   - [Flujo de Inteligencia CVE & Pipeline de Audio Siri](#flujo-de-inteligencia-cve--pipeline-de-audio-siri)
4. [Especificación Técnica de Contenedores](#4-especificación-técnica-de-contenedores)
   - [Politica de Hardening & Recursos](#política-de-hardening--recursos)
   - [Desglose por Servicio](#desglose-por-servicio)
5. [Motor de Persistencia (MongoDB 6.0)](#5-motor-de-persistencia-mongodb-60)
   - [Estructura de Bases de Datos](#estructura-de-bases-de-datos)
   - [Índices TTL & Ciclo de Vida de Logs](#índices-ttl--ciclo-de-vida-de-logs)
   - [Healthcheck & Resiliencia](#healthcheck--resiliencia)
6. [Configuración de Red en Router MikroTik (RouterOS)](#6-configuración-de-red-en-router-mikrotik-routeros)
7. [Referencia de APIs REST & WebSockets](#7-referencia-de-apis-rest--websockets)
8. [Procedimientos de Despliegue, Diagnóstico y Backup](#8-procedimientos-de-despliegue-diagnóstico-y-backup)
9. [Interconexión con Fase 2 (servicios-test / Wazuh + n8n)](#9-interconexión-con-fase-2-servicios-test--wazuh--n8n)

---

## 1. Visión General de la Infraestructura

El entorno está orquestado mediante **Docker Compose v2** sobre una red aislada tipo puente (*bridge network*) denominada `servicios_net`. Integra 7 contenedores interconectados con principios de mínimo privilegio, cuotas de hardware asignadas (CPU y RAM) y separación de responsabilidades:

- **Frontend & Orquestación:** Node.js 18/20 LTS con Express, WebSockets (`ws`) y dashboards SPA en Vanilla HTML5/CSS3/JavaScript con tipografía Inter y JetBrains Mono.
- **Seguridad Perimetral & SIEM:** Syslog-ng Open Source Edition, motor Suricata IDS en modo streaming TZSP, GeoIP MaxMind / IP2Location.
- **Domótica & IoT:** Driver de ingeniería inversa Tapo KLAP (cifrado local de capa de transporte).
- **Inteligencia de Amenazas:** Integración directa con los catálogos en tiempo real de **CISA KEV** y **GitHub Security Advisories API**.
- **Base de Datos Central:** MongoDB 6.0 Enterprise/Community con indexación temporal automática (TTL).

---

## 2. Matriz de Puertos, Protocolos y Enrutamiento

| Contenedor | Puerto Host | Puerto Contenedor | Protocolo | Servicio / Función | Visibilidad |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `dashboard` | **`80`** | `80` | TCP / HTTP | JRDB Central Operations Hub | Red LAN / Host |
| `syslog-engine` | **`514`** | `514` | UDP & TCP | Syslog Ingestion Daemon (MikroTik) | Red LAN |
| `omnivision-ui` | **`8080`** | `80` | TCP / HTTP / WS | OmniVision Syslog UI & Alertas IDS | Red LAN / Host |
| `suricata-ids` | **`37008`** | `37008` | UDP | Ingesta TZSP Streaming desde MikroTik | Red LAN |
| `db` | *Ninguno* | `27017` | TCP / Mongo | MongoDB Core Persistence Engine | Interno (`servicios_net`) |
| `domo-hub` | **`8085`** | `80` | TCP / HTTP | DomoHub Tapo Smart Home Hub | Red LAN / Host |
| `cve-radar` | **`8086`** | `80` | TCP / HTTP | VulnRadar & Siri Shortcuts Endpoint | Red LAN / Host |
| `stremio-server` | **`11470`** | `11470` | TCP / HTTP | Stremio Local Torrent & Media Engine | Red LAN / Host |

> [!NOTE]
> El puerto `27017` de MongoDB **no está expuesto al host** por razones de seguridad perimetral. Solo los contenedores pertenecientes a la red interna `servicios_net` pueden comunicarse con él utilizando el nombre de host `DB:27017`.

---

## 3. Topología de Red & Diagramas de Flujo

### Diagrama de Arquitectura de Contenedores

```mermaid
graph TB
    subgraph LAN["Red de Área Local (LAN 192.168.88.0/24)"]
        UserBrowser["Navegador Web (PC / Tablet / TV)"]
        MikroTik["Router MikroTik (RouterOS)"]
        AppleDevice["iPhone / Siri (Atajos de Voz)"]
        TapoDevices["Dispositivos Tapo (L530 / P100 / P110)"]
    end

    subgraph Host["Equipo Host (Docker Daemon)"]
        subgraph BridgeNet["Red Virtual Docker (servicios_net)"]
            
            subgraph WebServices["Servicios Web & Hub"]
                Dashboard["dashboard (Puerto 80)<br/>Operations Hub"]
                Omnivision["omnivision-ui (Puerto 8080)<br/>SIEM & Syslog UI"]
                DomoHub["domo-hub (Puerto 8085)<br/>KLAP Local Engine"]
                CVERadar["cve-radar (Puerto 8086)<br/>Vulnerability Radar"]
                Stremio["stremio-server (Puerto 11470)<br/>Streaming Node"]
            end

            subgraph Ingestion["Motores de Ingesta de Red"]
                SyslogNG["syslog-engine (Puerto 514 UDP/TCP)<br/>syslog-ng:latest"]
                Suricata["suricata-ids (Puerto 37008 UDP)<br/>Suricata IDS (TZSP Sniffer)"]
            end

            subgraph Database["Capa de Datos Persistente"]
                MongoDB[("db (MongoDB 6.0)<br/>Puerto interno 27017")]
            end

        end

        subgraph HostSockets["Interfaces Host"]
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
    Dashboard -.->|Lectura de métricas| HostProc
    Dashboard -.->|Docker API| DockerSock

    %% Ingesta MikroTik
    MikroTik -->|Syslog RFC5424 UDP/TCP 514| SyslogNG
    MikroTik -->|TZSP Stream UDP 37008| Suricata

    %% Persistencia
    Dashboard -->|Mongoose / Driver| MongoDB
    Omnivision -->|Logs & Alerts| MongoDB
    CVERadar -->|Cache CVEs| MongoDB
    SyslogNG -->|Volumen compartido| Omnivision
    Suricata -->|fast.log / eve.json| Omnivision

    %% Domótica
    DomoHub <-->|KLAP Protocol (AES-CBC)| TapoDevices

    %% Siri
    AppleDevice -->|GET /api/shortcuts/briefing| CVERadar
```

---

### Flujo de Ingesta de Seguridad (MikroTik $\rightarrow$ Syslog-ng / Suricata)

```mermaid
sequenceDiagram
    autonumber
    participant MK as MikroTik RouterOS
    participant SNG as syslog-engine (syslog-ng)
    participant SUR as suricata-ids (Suricata)
    participant VOL as Shared Volumes (/var/log)
    participant UI as omnivision-ui (Node.js)
    participant WS as Cliente Web (WebSocket)

    Note over MK,SNG: Ingesta de Logs del Firewall
    MK->>SNG: UDP/TCP 514 (Syslog Message)
    SNG->>VOL: Escribe en /var/log/syslog/router.log
    UI->>VOL: Watcher / Tail a router.log
    UI->>WS: Push de evento via WebSocket (/ws/logs)

    Note over MK,SUR: Detección de Intrusiones en Tiempo Real
    MK->>SUR: Packet Sniffer streaming (TZSP UDP 37008)
    SUR->>SUR: Decodifica TZSP & Aplica reglas ET / Locales
    alt Intrusión o Escaneo Detectado
        SUR->>VOL: Escribe alerta en /var/log/suricata/fast.log
        UI->>VOL: Parser de fast.log
        UI->>WS: Alerta emergente en el banner SIEM con CVE/Severidad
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

    UI->>Node: POST /api/devices/l530-1/color { hue: 210, sat: 80 }
    Note over Node,Tapo: Handshake de Cifrado Local (KLAP)
    Node->>Tapo: Petición de Handshake (Local Seed)
    Tapo-->>Node: Respuesta con Server Seed
    Node->>Node: Deriva clave de sesión (AES-CBC + HMAC-SHA256)
    Node->>Tapo: Payload cifrado (set_device_info con brillo y color)
    Tapo-->>Node: Respuesta cifrada OK (status 0)
    Node-->>UI: 200 OK { success: true }
```

---

### Flujo de Inteligencia CVE & Pipeline de Audio Siri

```mermaid
sequenceDiagram
    autonumber
    participant Siri as iPhone / Siri (Voz)
    participant CR as cve-radar (Node.js)
    participant CISA as CISA KEV (GitHub Raw Mirror)
    participant GHSA as GitHub Security Advisories API
    participant MDB as MongoDB (cve_radar)

    Note over CR,GHSA: Tarea Periódica de Ingesta (Background Poller)
    CR->>CISA: Consulta known_exploited_vulnerabilities.json
    CR->>GHSA: Consulta advisories (Critical & Composer)
    CR->>CR: Cruza con Watchlist (MikroTik, Linux, Docker, PHP...)
    CR->>MDB: Actualiza colección 'cves' con score CVSS y banderas KEV

    Note over Siri,CR: Solicitud de Voz
    Siri->>CR: GET /api/shortcuts/briefing?days=7
    CR->>MDB: Filtra CVEs de la última semana
    CR->>CR: Ejecuta generateHumanizedSiriSpeech()
    CR-->>Siri: "Buenas tardes, Administrador. Aquí tienes tu boletín..."
    Siri->>Siri: Motor de Voz Text-To-Speech lee el resumen
```

---

## 4. Especificación Técnica de Contenedores

### Política de Hardening & Recursos

Cada contenedor implementa las siguientes directivas de producción en `docker-compose.yml`:
- **`security_opt: - no-new-privileges:true`**: Previene que procesos internos escalen privilegios mediante binarios setuid/setgid.
- **Límites de Hardware (`mem_limit` y `cpus`)**: Evita condiciones de agotamiento de recursos (*OOM Killer*) que puedan comprometer al host.
- **Rotación de Logs (`json-file`)**: Límite estricto `max-size: "10m"` y `max-file: "3"` por contenedor para evitar la saturación inadvertida del disco duro.
- **Acceso de Solo Lectura (`:ro`)**: Montajes sensibles del sistema (`/proc`, `/sys`, `/etc/localtime`, `/var/run/docker.sock`) están restringidos a solo lectura en los contenedores donde no se requiera mutación.

---

### Desglose por Servicio

#### 1. `dashboard` (JRDB Operations Hub)
- **Imagen:** `jrdb_dashboard:latest` (construida localmente desde `./dashboard`).
- **Límites:** `mem_limit: 384m`, `cpus: 1.0`.
- **Entorno:** `PORT=80`, `MONGO_URL=mongodb://DB:27017/jrdb_dashboard`, `TZ=Europe/Madrid`.
- **Montajes:**
  - `/var/run/docker.sock:/var/run/docker.sock:ro` (Lectura del daemon Docker).
  - `/proc:/host/proc:ro` y `/sys:/host/sys:ro` (Lectura de telemetría de hardware real del host).
  - `./dashboard/data:/app/data` (Persistencia de configuración local y usuarios).

#### 2. `syslog-engine` (Syslog-ng Daemon)
- **Imagen:** `balabit/syslog-ng:latest`.
- **Límites:** `mem_limit: 384m`, `cpus: 1.0`.
- **Puertos:** `514:514/udp`, `514:514/tcp`.
- **Montajes:**
  - `./omnivision/syslog-ng.conf:/etc/syslog-ng/syslog-ng.conf:ro`.
  - `omnivision_logs:/var/log/syslog` (Volumen compartido con OmniVision UI).

#### 3. `omnivision-ui` (SIEM & Syslog Center)
- **Imagen:** `jrdb_omnivision_ui:latest` (construida localmente desde `./omnivision`).
- **Límites:** `mem_limit: 384m`, `cpus: 1.0`.
- **Puertos:** `8080:80`.
- **Entorno:** `PORT=80`, `LOG_FILE=/var/log/syslog/router.log`, `MONGO_URL=mongodb://DB:27017/omnivision`, `SURICATA_CONTAINER_NAME=Suricata_IDS`.
- **Montajes:**
  - `omnivision_logs:/var/log/syslog`.
  - `omnivision_suricata_logs:/var/log/suricata:ro`.
  - `./omnivision/suricata/rules:/var/lib/suricata/rules:ro`.
  - `/var/run/docker.sock:/var/run/docker.sock` (Control de reinicio del motor IDS).

#### 4. `suricata-ids` (Intrusion Detection System)
- **Imagen:** `jasonish/suricata:latest`.
- **Límites:** `mem_limit: 1024m`, `cpus: 2.0`.
- **Capacidades Linux:** `cap_add: [NET_ADMIN, NET_RAW, SYS_NICE]`.
- **Puertos:** `37008:37008/udp` (Ingesta de paquetes TZSP).
- **Entorno:** `SURICATA_OPTIONS=-c /etc/suricata/suricata.yaml -i eth0`.
- **Montajes:**
  - `./omnivision/suricata/suricata.yaml:/etc/suricata/suricata.yaml`.
  - `./omnivision/suricata/rules:/var/lib/suricata/rules`.
  - `omnivision_suricata_logs:/var/log/suricata`.

#### 5. `db` (MongoDB 6.0)
- **Imagen:** `mongo:6.0`.
- **Límites:** `mem_limit: 768m`, `cpus: 1.5`.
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
- **Imagen:** `jrdb_domohub_ui:latest` (construida desde `./domohub`).
- **Límites:** `mem_limit: 256m`, `cpus: 0.5`.
- **Puertos:** `8085:80`.
- **Entorno:** `PORT=80`, `TAPO_EMAIL`, `TAPO_PASSWORD`.
- **Montajes:** `./domohub/data:/app/data`.

#### 7. `cve-radar` (VulnRadar & iOS Engine)
- **Imagen:** `jrdb_cve_radar:latest` (construida desde `./cveradar`).
- **Límites:** `mem_limit: 384m`, `cpus: 1.0`.
- **Puertos:** `8086:80`.
- **Entorno:** `PORT=80`, `MONGO_URL=mongodb://DB:27017/cve_radar`.
- **Montajes:** `./cveradar/data:/app/data`.

#### 8. `stremio-server` (Streaming Engine)
- **Imagen:** `stremio/server:latest`.
- **Límites:** `mem_limit: 1024m`, `cpus: 2.0`.
- **Puertos:** `11470:11470`.
- **Entorno:** `SERVER_PORT=11470`, `NO_CORS=1`, `CORS_ORIGINS=*`.
- **Montajes:** `./stremio-cache:/root/.stremio-server`.

---

## 5. Motor de Persistencia (MongoDB 6.0)

### Estructura de Bases de Datos
1. `jrdb_dashboard`:
   - Colección `users`: Cuentas locales con hash seguro de contraseñas y roles (`admin`, `operator`).
   - Colección `settings`: Configuración de targets watchdog, URLs y preferencias de vista.
2. `omnivision`:
   - Colección `logs`: Almacenamiento indexado de eventos RouterOS procesados.
   - Colección `alerts`: Detecciones generadas por Suricata IDS.
3. `cve_radar`:
   - Colección `cves`: Catálogo unificado de vulnerabilidades normalizadas con metadata de riesgo.

### Índices TTL & Ciclo de Vida de Logs
Para evitar que el volumen de la base de datos crezca indefinidamente en el disco del anfitrión, OmniVision inicializa un **índice TTL** en el arranque:
```javascript
logsCollection.createIndex({ "createdAt": 1 }, { expireAfterSeconds: 7776000 });
```
Esto garantiza la eliminación automática en segundo plano de cualquier registro de red que supere los **90 días de antigüedad** sin requerir tareas cron manuales.

---

## 6. Configuración de Red en Router MikroTik (RouterOS)

Para habilitar la telemetría completa hacia el stack Docker, ejecuta los siguientes comandos desde la terminal de **WinBox** o **SSH** de tu router MikroTik (reemplaza `192.168.88.245` por la dirección IP de tu máquina Docker):

```routeros
# ==============================================================================
# 1. CONFIGURACIÓN DEL SERVIDOR REMOTO SYSLOG (OMNIVISION)
# ==============================================================================
/system logging action
add name="docker-omnivision" target=remote remote=192.168.88.245 remote-port=514 \
    src-address=192.168.88.1 bsd-syslog=yes syslog-facility=daemon syslog-severity=auto

# Enviar eventos de firewall y advertencias del sistema
/system logging
add action=docker-omnivision topics=firewall
add action=docker-omnivision topics=warning
add action=docker-omnivision topics=critical

# ==============================================================================
# 2. CONFIGURACIÓN DEL PACKET STREAMING TZSP (SURICATA IDS)
# ==============================================================================
/tool sniffer
set streaming-enabled=yes streaming-server=192.168.88.245:37008 filter-interface=ether1
/tool sniffer start
```

---

## 7. Referencia de APIs REST & WebSockets

### A. JRDB Operations Hub (`:80`)
- `GET /api/metrics`: Retorna métricas en vivo de CPU, RAM, Network I/O y Disk en formato JSON.
- `GET /api/containers`: Lista de contenedores con uptime, consumo y puertos.
- `POST /api/containers/:id/restart`: Reinicia el contenedor especificado.
- `POST /api/containers/:id/stop`: Detiene el contenedor.
- `POST /api/containers/:id/start`: Inicia el contenedor.
- `GET /api/containers/:id/logs`: Devuelve los últimos 200 registros de logs de Docker.
- `GET /api/backups/export`: Descarga un volcado JSON con los datos de MongoDB.

### B. OmniVision SIEM (`:8080`)
- `WS /ws/logs`: Conexión WebSocket para streaming bidireccional de registros en tiempo real.
- `POST /api/login`: Autenticación con contraseña de administración.
- `POST /api/test-alert`: Dispara una alerta de prueba de Suricata para validar la interfaz.

### C. DomoHub Tapo (`:8085`)
- `GET /api/devices`: Lista de bombillas y enchufes con su estado de conexión local.
- `POST /api/devices/:id/toggle`: Alterna el estado (On / Off).
- `POST /api/devices/:id/color`: Modifica el color RGB o temperatura de una bombilla L530:
  ```json
  { "hue": 120, "saturation": 100, "brightness": 75 }
  ```
- `POST /api/devices/:id/brightness`: Ajusta el brillo porcentual (1 - 100).

### D. VulnRadar / CVE Radar (`:8086`)
- `GET /api/shortcuts/briefing`:
  - `?days=7`: Resumen de la última semana (por defecto).
  - `?format=json`: Respuesta estructurada para scripts y widgets.
  - `?format=text`: Texto plano optimizado para síntesis de voz en Siri.
- `GET /api/shortcuts/today`: Top 10 de vulnerabilidades para widgets de iOS.
- `GET /feed.xml`: Canal de noticias en formato RSS estándar.

---

## 8. Procedimientos de Despliegue, Diagnóstico y Backup

### Despliegue Limpio del Stack
```bash
# 1. Clonar el repositorio
git clone <URL_DEL_REPOSITORIO>
cd servicio

# 2. Configurar variables de entorno desde la plantilla
cp .env.example .env
# Edita .env con tus parámetros (USER_NAME, ROUTER_IP, OMNIVISION_ADMIN_PASSWORD...)

# 3. Desplegar los contenedores en segundo plano
docker compose up -d --build

# 4. Comprobar que todos los servicios están 'Up' y 'healthy'
docker compose ps
```

### Inspección de Registros
```bash
# Ver logs de todo el stack en vivo
docker compose logs -f

# Ver logs de un contenedor específico
docker compose logs -f omnivision-ui
docker compose logs -f suricata-ids
```

### Parada y Limpieza
```bash
# Parar contenedores manteniendo volúmenes de datos
docker compose down

# Parada completa eliminando volúmenes (precaución: borra histórico de BD)
docker compose down -v
```

---

## 9. Interconexión con Fase 2 (`servicios-test` / Wazuh + n8n)

En el directorio hermano `servicios-test` se encuentra la suite avanzada de ciberseguridad corporativa y SOAR:
- **Wazuh Indexer (OpenSearch)** en el puerto `9200`.
- **Wazuh Manager** en el puerto `1514/1515` e ingesta Syslog alternativa en `15140`.
- **Wazuh Dashboard** en el puerto `8443` (HTTPS).
- **n8n Automation Engine** en el puerto `5678` (HTTP).

El mapeo de puertos de ambos directorios fue planificado para operar de forma concurrente en el mismo host sin colisiones de puertos ni solapamiento de redes virtuales Docker. Para desplegar la Fase 2, consulta [`servicios-test/GUIA_DESPLIEGUE.md`](../servicios-test/GUIA_DESPLIEGUE.md).

---
*Especificación técnica elaborada para la infraestructura JRDB Local Services.*
