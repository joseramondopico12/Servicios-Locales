# 🚀 JRDB Local Services & Homelab Ecosystem

![JRDB Local Services Banner](docs/img/services_banner.jpg)

<p align="center">
  <img src="https://img.shields.io/badge/Docker_Compose-v2.x-2496ED?style=for-the-badge&logo=docker&logoColor=white" alt="Docker Compose" />
  <img src="https://img.shields.io/badge/Node.js-18%2F20_LTS-339933?style=for-the-badge&logo=node.js&logoColor=white" alt="Node.js" />
  <img src="https://img.shields.io/badge/MongoDB-6.0-47A248?style=for-the-badge&logo=mongodb&logoColor=white" alt="MongoDB" />
  <img src="https://img.shields.io/badge/Suricata_IDS-7.x-CC0000?style=for-the-badge&logo=security&logoColor=white" alt="Suricata IDS" />
  <img src="https://img.shields.io/badge/MikroTik-RouterOS_v7-00457C?style=for-the-badge&logo=mikrotik&logoColor=white" alt="MikroTik" />
  <img src="https://img.shields.io/badge/Tapo-KLAP_Local-00A9E0?style=for-the-badge&logo=tp-link&logoColor=white" alt="Tapo KLAP" />
  <img src="https://img.shields.io/badge/License-MIT-blue?style=for-the-badge" alt="License" />
</p>

---

## 🌟 Resumen del Proyecto

**JRDB Local Services** es una suite integral de infraestructura y observabilidad para entornos locales (*Homelab* / *Small Office*). Integra en un único stack orquestado con **Docker Compose**:
1. **Centro de Control & Monitor de Host (Puerto 80):** Monitoreo de telemetría de hardware (CPU, RAM, Red I/O, Disco), lanzador de aplicaciones y gestión visual de contenedores Docker.
2. **SIEM & Centro de Logs OmniVision (Puerto 8080 & 514):** Ingesta Syslog en tiempo real desde routers MikroTik y detección de intrusiones con el motor **Suricata IDS** vía *TZSP streaming*.
3. **Domótica Local DomoHub (Puerto 8085):** Control local sin nube de bombillas y enchufes inteligentes **TP-Link Tapo** mediante el protocolo cifrado KLAP.
4. **Inteligencia de Vulnerabilidades VulnRadar (Puerto 8086):** Radar de CVEs con ingesta de alertas **CISA KEV**, cruce automático con tu infraestructura y **boletín de audio matutino para Siri / Atajos de iPhone**.
5. **Streaming Multimedia Stremio (Puerto 11470):** Servidor local y caché de streaming acelerado.
6. **Motor de Datos Central (MongoDB 6.0):** Persistencia optimizada con rotación automática mediante índices TTL a 90 días.

---

## 📋 Catálogo de Servicios y Mapeo de Puertos

| Servicio | Puerto Host | Protocolo | Descripción | URL Directa |
| :--- | :---: | :---: | :--- | :--- |
| **JRDB Operations Hub** | `80` | HTTP | Panel principal, telemetría y gestor de contenedores | [http://localhost](http://localhost) |
| **OmniVision SIEM Hub** | `8080` | HTTP / WS | Visualizador de logs MikroTik y alertas Suricata IDS | [http://localhost:8080](http://localhost:8080) |
| **Syslog Ingestion Engine**| `514` | UDP / TCP | Receptor de registros Syslog-ng de la red local | `syslog://<IP_HOST>:514` |
| **Suricata IDS Engine** | `37008` | UDP | Ingesta de paquetes duplicados (TZSP) desde el router | `tzsp://<IP_HOST>:37008` |
| **DomoHub Tapo** | `8085` | HTTP | Control domótico y consumo eléctrico en tiempo real | [http://localhost:8085](http://localhost:8085) |
| **JRDB VulnRadar** | `8086` | HTTP | Radar CVE, feed de amenazas y endpoints para Siri | [http://localhost:8086](http://localhost:8086) |
| **Stremio Engine** | `11470`| HTTP | Servidor multimedia y acelerador de streaming | [http://localhost:11470](http://localhost:11470) |
| **MongoDB Core (DB)** | `27017`| TCP | Base de datos persistente (acceso interno en red Docker) | *Red Interna* |

---

## 🏛️ Arquitectura General del Sistema

```mermaid
graph TD
    subgraph LAN["Red Local Doméstica / Oficina (LAN)"]
        MikroTik["Router MikroTik (RouterOS)"]
        IoT["Dispositivos Tapo (L530 / P110)"]
        Clients["Navegadores & Atajos Siri iOS"]
    end

    subgraph Host["Servidor Anfitrión Docker"]
        subgraph Net["Red Docker Virtual (servicios_net)"]
            Hub["Operations Hub (:80)"]
            Omni["OmniVision SIEM (:8080)"]
            Syslog["Syslog-ng (:514)"]
            Suri["Suricata IDS (:37008)"]
            Domo["DomoHub Tapo (:8085)"]
            CVE["VulnRadar (:8086)"]
            Strem["Stremio (:11470)"]
            Mongo[("MongoDB 6.0 (:27017)")]
        end
    end

    MikroTik -->|Syslog RFC5424 :514| Syslog
    MikroTik -->|TZSP Stream :37008| Suri
    Syslog --> Omni
    Suri --> Omni
    Clients -->|HTTP :80| Hub
    Clients -->|HTTP :8080| Omni
    Clients -->|HTTP :8085| Domo
    Clients -->|HTTP :8086| CVE
    Clients -->|HTTP :11470| Strem
    Domo <-->|Protocolo KLAP Local| IoT
    Hub --> Mongo
    Omni --> Mongo
    CVE --> Mongo
```

---

## 📸 Galería Visual del Ecosistema

### 1. JRDB Central Operations Hub & Monitor (Puerto 80)
Panel de control con telemetría en tiempo real del equipo anfitrión (CPU, RAM, Rendimiento de Red y Almacenamiento), lanzador de servicios y consola para gestionar contenedores Docker sin necesidad de terminal SSH.

![Operations Hub Preview](docs/img/dashboard_preview.jpg)

---

### 2. OmniVision Syslog & Suricata SIEM Center (Puerto 8080)
Centro de auditoría y ciberseguridad con streaming por WebSockets de los eventos del firewall de MikroTik, mapa mundial de geolocalización de ataques (GeoIP) y alertas críticas del motor de detección de intrusiones Suricata.

![OmniVision SIEM Preview](docs/img/omnivision_preview.jpg)

---

### 3. DomoHub Tapo — Control Domótico Local (Puerto 8085)
Gestión directa de bombillas Tapo L530 (rueda de color RGB, temperatura cálida/fría y brillo) y enchufes Tapo P100/P110 con telemetría de potencia activa en vatios (**W**) en tiempo real, operando 100% en red local.

![DomoHub Preview](docs/img/domohub_preview.jpg)

---

### 4. JRDB VulnRadar & Integración con Atajos de Siri (Puerto 8086)
Monitorización continua de vulnerabilidades críticas y explotación activa (**CISA KEV** y **GitHub Advisories**) con motor de síntesis de voz listo para ser invocado desde tu iPhone diciendo: *"Oye Siri, dame mi boletín de seguridad"*.

![CVE Radar Preview](docs/img/cveradar_preview.jpg)

---

## ⚡ Guía de Despliegue Rápido

### Requisitos Previos
- **Docker Engine 24.0+** y **Docker Compose v2.0+** instalados en el sistema anfitrión (Linux, Windows con WSL2 o macOS).
- Puertos libres en el host: `80`, `8080`, `8085`, `8086`, `11470`, `514` (UDP/TCP) y `37008` (UDP).

### Paso 1: Configurar Variables de Entorno
Copia la plantilla `.env.example` como `.env` y personaliza tu nombre, IP de router y contraseñas:
```bash
# En Linux / macOS / Git Bash:
cp .env.example .env

# En Windows PowerShell:
Copy-Item .env.example .env
```
Edita `.env` para indicar tu nombre para Siri (`USER_NAME`), la IP de tu router (`ROUTER_IP`) y tu contraseña de administrador para OmniVision (`OMNIVISION_ADMIN_PASSWORD`).

### Paso 2: Desplegar los Contenedores
```bash
docker compose up -d --build
```

### Paso 3: Verificar el Estado de los Contenedores
```bash
docker compose ps
```
Todos los contenedores deben figurar con estado `Up` y `healthy`.

### Paso 4: Abrir en el Navegador
Abre tu navegador web favorito y entra en:
```text
http://localhost
```

---

## 📚 Documentación Detallada

Para consultar la información completa, consulta las dos guías especializadas:

- 📘 **[Manual de Usuario y Operación Cotidiana (docs/GUIA_USUARIO.md)](docs/GUIA_USUARIO.md)**  
  Guía didáctica para el usuario final: navegación por los paneles, lectura de métricas, activación del modo Kiosk/NOC para pantallas de pared, control domótico de luces y configuración paso a paso del **Atajo de Siri en iPhone**.

- 🛠️ **[Manual Técnico, Arquitectura y APIs (docs/ARQUITECTURA_TECNICA.md)](docs/ARQUITECTURA_TECNICA.md)**  
  Documentación para desarrolladores y DevOps: diagramas de secuencia, política de recursos y seguridad (`no-new-privileges`, cuotas de CPU/RAM), comandos CLI de MikroTik RouterOS, esquema de colecciones MongoDB con índices TTL, y catálogo de endpoints REST / WebSockets.

- 🧪 **[Fase 2: Stack de Pruebas Wazuh SIEM + n8n SOAR (../servicios-test/GUIA_DESPLIEGUE.md)](../servicios-test/GUIA_DESPLIEGUE.md)**  
  Guía para el despliegue del stack avanzado con Wazuh Manager, Indexer (OpenSearch), Dashboard y motor de flujos con IA en n8n.

---

## 🛡️ Seguridad y Buenas Prácticas Implementadas

- **Aislamiento de Procesos:** Todos los contenedores cuentan con la bandera `security_opt: [no-new-privileges:true]`.
- **Topes de Hardware:** Asignación explícita de `mem_limit` y `cpus` en cada servicio para proteger la estabilidad del host.
- **Protección contra Llenado de Disco:** Rotación estricta de logs de Docker con driver `json-file` limitado a `max-size: 10m` y `max-file: 3`.
- **Indexación TTL en MongoDB:** Limpieza automática en segundo plano de registros de logs que superen los 90 días de antigüedad.
- **Sin Dependencia de la Nube para IoT:** Control domótico Tapo local mediante protocolo KLAP con cifrado de capa de transporte.

---

## 🧰 Comandos Útiles de Mantenimiento

```bash
# Ver registros en tiempo real de todos los servicios
docker compose logs -f

# Reiniciar un servicio puntual (ej. DomoHub)
docker compose restart domo-hub

# Detener los servicios sin borrar datos
docker compose stop

# Detener y eliminar contenedores manteniendo los volúmenes intactos
docker compose down

# Ver estadísticas de consumo de CPU y RAM de Docker en vivo
docker stats
```

---

## 📄 Licencia

Este proyecto está bajo la Licencia **MIT**. Consulta el archivo de licencia para más detalles.
