# 🚀 Guía de Despliegue Manual — Fase 2 (servicios-test)

Este directorio contiene el stack de pruebas de la **Fase 2**:
* **Wazuh Indexer (OpenSearch)**: Motor de indexación y base de datos de telemetría de seguridad.
* **Wazuh Manager**: Motor de análisis, reglas, decodificadores y receptor Syslog.
* **Wazuh Dashboard**: Consola web visual para análisis forense y mapeo MITRE ATT&CK.
* **n8n**: Motor de automatización (SOAR) para orquestación con IA y notificaciones.

> [!NOTE]
> Todos los puertos han sido configurados para **no entrar en conflicto** con tu entorno productivo actual (`Docker/servicio`).

---

## 📋 Mapeo de Puertos y Servicios

| Servicio | Puerto Host | Protocolo | Descripción |
| :--- | :---: | :---: | :--- |
| **Wazuh Dashboard** | `8443` | HTTPS | Interfaz web de análisis de seguridad |
| **n8n Automation** | `5678` | HTTP | Interfaz de flujos automatizados con IA |
| **Wazuh Syslog (Test)** | `15140` | UDP / TCP | Ingesta de prueba para RouterOS de MikroTik |
| **Wazuh Agent Comms** | `1514` | TCP | Comunicación de agentes (Windows / Linux) |
| **Wazuh Enrollment** | `1515` | TCP | Registro automático de agentes |
| **Wazuh API** | `55000` | HTTPS | API REST interna |
| **Wazuh Indexer** | `9200` | HTTPS | API OpenSearch (solo red interna / host) |

---

## 🛠️ Paso 1: Generar los Certificados SSL Internos

Wazuh requiere certificados TLS válidos para la comunicación entre sus componentes. Se ha preparado un contenedor automatizado para generarlos con un solo comando.

Abre PowerShell en este directorio (`d:\Desarrollo\Docker\servicios-test`) y ejecuta:

```powershell
.\generar-certificados.ps1
```

*(Alternativamente, puedes ejecutar directamente: `docker compose -f generate-certs.yml run --rm generator`)*

Verifica que se ha creado la carpeta `./config/wazuh_indexer_ssl_certs/` con los archivos `.pem`.

---

## 🚀 Paso 2: Desplegar el Stack en Docker

Una vez generados los certificados, inicia los contenedores en segundo plano:

```powershell
docker compose up -d
```

> [!TIP]
> La primera vez puede tardar unos minutos en descargar las imágenes oficiales de Wazuh (`~2 GB`) y OpenSearch.

Para comprobar el estado de arranque de los contenedores:

```powershell
docker compose ps
```

Para ver los registros en tiempo real:

```powershell
docker compose logs -f
```

---

## 🌐 Paso 3: Acceso a las Plataformas

### 1. Wazuh Dashboard
* **URL:** [https://localhost:8443](https://localhost:8443)
* **Usuario:** `admin`
* **Contraseña:** `admin` *(o la definida en `.env`)*

> [!WARNING]
> Como los certificados son autofirmados para el laboratorio, el navegador mostrará una advertencia de seguridad. Pulsa en **"Avanzado"** $\rightarrow$ **"Continuar a localhost (no seguro)"**.

### 2. n8n (Motor de Automatización)
* **URL:** [http://localhost:5678](http://localhost:5678)
* **Configuración inicial:** En el primer acceso te pedirá crear tu cuenta de usuario administrador local (nombre, email y contraseña).

---

## 🛑 Comandos Útiles de Mantenimiento

* **Parar los servicios temporalmente (sin borrar datos):**
  ```powershell
  docker compose stop
  ```
* **Reanudar los servicios:**
  ```powershell
  docker compose start
  ```
* **Bajar el stack liberando memoria:**
  ```powershell
  docker compose down
  ```
* **Bajar el stack eliminando todos los volúmenes de prueba (reinicio limpio):**
  ```powershell
  docker compose down -v
  ```
