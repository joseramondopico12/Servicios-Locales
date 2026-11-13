# 📖 Manual de Usuario y Operación Cotidiana
## Ecosistema de Servicios Locales JRDB (Fase 1)

![Ecosistema JRDB](img/services_banner.jpg)

Bienvenido a la **Guía de Usuario** del ecosistema de servicios locales de JRDB (Fase 1). Este documento está diseñado para que cualquier usuario u operador pueda interactuar, administrar y aprovechar cada una de las herramientas desplegadas en su entorno local, tanto desde un ordenador como desde un smartphone, tablet o pantalla de pared dedicada.

---

## 📑 Tabla de Contenidos
1. [Acceso General a los Servicios](#-acceso-general-a-los-servicios)
2. [JRDB Operations Hub (Puerto 80)](#-1-jrdb-operations-hub-puerto-80)
   - [Monitoreo de Salud y Telemetría del Servidor](#monitoreo-de-salud-y-telemetría-del-servidor)
   - [Alternador de Nodos (Host Local vs VM Remota)](#alternador-de-nodos-host-local-vs-vm-remota)
   - [Gestión Visual y Consola de Contenedores Docker](#gestión-visual-y-consola-de-contenedores-docker)
   - [Modo Pantalla Completa (NOC / Wallboard)](#modo-pantalla-completa-noc--wallboard)
   - [Copias de Seguridad (Backups DB)](#copias-de-seguridad-backups-db)
3. [OmniVision Syslog & SIEM Center (Puerto 8080)](#-2-omnivision-syslog--siem-center-puerto-8080)
   - [Autenticación Segura y Protección contra Fuerza Bruta](#autenticación-segura-y-protección-contra-fuerza-bruta)
   - [Streaming de Logs MikroTik en Tiempo Real](#streaming-de-logs-mikrotik-en-tiempo-real)
   - [Alertas del Detector de Intrusiones (Suricata IDS)](#alertas-del-detector-de-intrusiones-suricata-ids)
   - [Mapa Mundial GeoIP de Tráfico](#mapa-mundial-geoip-de-tráfico)
4. [DomoHub Tapo — Control Domótico Local (Puerto 8085)](#-3-domohub-tapo--control-domótico-local-puerto-8085)
   - [Operación 100% Local (Protocolo Cifrado KLAP)](#operación-100-local-protocolo-cifrado-klap)
   - [Control de Iluminación Inteligente (Tapo L530)](#control-de-iluminación-inteligente-tapo-l530)
   - [Monitoreo Energético y Enchufes (Tapo P100 / P110)](#monitoreo-energético-y-enchufes-tapo-p100--p110)
   - [Escenas Rápidas](#escenas-rápidas)
5. [JRDB VulnRadar / CVE Radar (Puerto 8086)](#-4-jrdb-vulnradar--cve-radar-puerto-8086)
   - [Radar de Amenazas y Explotación Activa (CISA KEV)](#radar-de-amenazas-y-explotación-activa-cisa-kev)
   - [Integración con Siri & Atajos de iOS (Boletín Hablado)](#integración-con-siri--atajos-de-ios-boletín-hablado)
   - [Widgets JSON y Canal de Noticias RSS](#widgets-json-y-canal-de-noticias-rss)
6. [Stremio Streaming Server (Puerto 11470)](#-5-stremio-streaming-server-puerto-11470)
7. [Preguntas Frecuentes y Diagnóstico (FAQ)](#-preguntas-frecuentes-y-diagnóstico-faq)

---

## 🌐 Acceso General a los Servicios

Todos los servicios se ejecutan de manera privada en tu red local. Puedes acceder a ellos desde el ordenador anfitrión mediante `localhost`, o desde cualquier otro dispositivo de la red (teléfono móvil, tablet, ordenador portátil o Smart TV) usando la dirección IP local del servidor (por ejemplo, `192.168.250.118`):

| Servicio | Acceso Local (Mismo equipo) | Acceso en Red LAN | Función Principal | Sonda de Salud |
| :--- | :--- | :--- | :--- | :--- |
| **JRDB Operations Hub** | [http://localhost](http://localhost) | `http://192.168.250.118:80` | Panel maestro, monitor de hardware y Docker | `GET /api/health` |
| **OmniVision SIEM Hub** | [http://localhost:8080](http://localhost:8080) | `http://192.168.250.118:8080` | Centro de logs RouterOS, alertas IDS y GeoIP | `GET /api/health` |
| **DomoHub Tapo** | [http://localhost:8085](http://localhost:8085) | `http://192.168.250.118:8085` | Control de luces, enchufes y potencia (W) | `GET /api/health` |
| **JRDB VulnRadar** | [http://localhost:8086](http://localhost:8086) | `http://192.168.250.118:8086` | Ciberseguridad, alertas CISA KEV y boletín Siri | `GET /api/health` |
| **Stremio Engine** | [http://localhost:11470](http://localhost:11470) | `http://192.168.250.118:11470` | Motor multimedia y acelerador de streaming | *Puerto 11470* |

> [!TIP]
> Todas las interfaces cuentan con diseño **Ultra-Responsive**: los controles se adaptan dinámicamente si entras desde un teléfono móvil con pantalla pequeña, un iPad o un televisor de 65 pulgadas en resolución 4K.

---

## 🖥️ 1. JRDB Operations Hub (Puerto 80)

El **Operations Hub** es la consola central del ecosistema. Desde aquí supervisas el hardware del equipo anfitrión, mides la latencia hacia tu router y gestionas todos los contenedores Docker sin necesidad de abrir una terminal de texto.

![Operations Hub Preview](img/dashboard_preview.jpg)

### Monitoreo de Salud y Telemetría del Servidor
En la parte superior dispones de tarjetas interactivas con gráficas de tendencia (*sparklines*):
- **CPU (Procesador):** Porcentaje de carga y conteo de núcleos. Si la carga excede el 85%, el indicador alerta en color ámbar/rojo.
- **Memoria RAM:** Porcentaje y cantidad exacta consumida en megabytes (ej. `4.2 GB / 16.0 GB`).
- **Red I/O:** Velocidad de transferencia de subida (TX) y bajada (RX) en tiempo real, junto al volumen acumulado.
- **Almacenamiento (Disco):** Espacio libre y ocupado en la partición raíz para anticipar cualquier saturación de disco.
- **Uptime & Host:** Tiempo ininterrumpido de encendido del servidor y su dirección IP asignada.
- **Frecuencia de Actualización:** Ajusta el intervalo de sondeo en la barra superior: **3s**, **5s**, **10s** o **Manual**.

### Alternador de Nodos (Host Local vs VM Remota)
En el centro de la barra superior encontrarás el interruptor de destino:
- **Host Local (Servicios):** Muestra el estado del anfitrión donde corre el stack principal.
- **VM Remota:** Permite conectarse a una segunda máquina o máquina virtual (configurada en `REMOTE_HOST_URL` en tu `.env`) para supervisar un segundo nodo de infraestructura desde la misma vista unificada.

### Gestión Visual y Consola de Contenedores Docker
En la tabla inferior se listan todos los contenedores en ejecución:
- **Estado en Vivo:** Indicador verde (`running / healthy`), amarillo (`restarting`) o rojo (`exited`).
- **Consumo Individual:** CPU % y RAM utilizada por cada contenedor en tiempo real.
- **Mapeo de Puertos:** Enlaces rápidos para saber qué puerto atiende cada servicio.
- **Acciones Disponibles:**
  - 🔄 **Reiniciar:** Reinicia el contenedor si experimenta lentitud.
  - ⏹️ **Detener / Iniciar:** Apaga o enciende el contenedor bajo demanda.
  - 📄 **Ver Logs:** Abre un modal estilo terminal con los últimos registros de Docker, con buscador de texto y botón para copiar al portapapeles.
  - 💻 **Consola Interactiva (Exec):** Permite ejecutar diagnósticos rápidos sin salir del navegador.

### Modo Pantalla Completa (NOC / Wallboard)
Ideal para tablets montadas en pared, monitores secundarios o pantallas de sala de control:
1. Haz clic en el botón con el icono de maximizar (**Expandir**) en la esquina superior derecha.
2. La interfaz entrará en **Modo Kiosk / NOC**, ocultando elementos no esenciales y aumentando el contraste de métricas clave.

### Copias de Seguridad (Backups DB)
El botón **Backups DB** en la cabecera abre el gestor de respaldos de MongoDB:
- **Generar Backup:** Crea instantáneamente un volcado JSON comprimido con todas las configuraciones, logs, historiales y usuarios (requiere permisos de administrador).
- **Descargar:** Descarga el volcado a tu equipo local. Por motivos de seguridad (control de acceso RBAC), la descarga requiere una sesión activa de administrador (`token` verificado).
- **Eliminar:** Limpia copias de seguridad antiguas para ahorrar espacio.

---

## 🛡️ 2. OmniVision Syslog & SIEM Center (Puerto 8080)

**OmniVision** es el centro de operaciones de ciberseguridad (SOC) del hogar y la oficina. Recibe, correlaciona y presenta en tiempo real los registros del firewall MikroTik y las alertas del motor de detección de intrusiones Suricata IDS.

![OmniVision SIEM Preview](img/omnivision_preview.jpg)

### Autenticación Segura y Protección contra Fuerza Bruta
- Para acceder a las funciones avanzadas y reiniciar servicios, introduce la contraseña de administrador definida en tu archivo `.env`.
- **Protección Activa de Endpoints Administrativos:** Por motivos de seguridad y preservación de evidencia forense, las siguientes operaciones requieren obligatoriamente una sesión autenticada de administrador (`requireAdminAuth`):
  - 🗑️ **Limpieza de Registros:** Truncado del fichero activo de logs MikroTik (`POST /api/logs/clear`).
  - 🔄 **Actualización de Reglas IDS:** Descarga y recarga de reglas Suricata (`POST /api/suricata/update-rules`).
  - ⚠️ **Inyección de Alertas de Prueba:** Emisión de eventos simulados (`POST /api/test-alert`).
  - 🐳 **Consulta de Logs Docker:** Inspección de registros del daemon Docker del host (`GET /api/docker/containers/:id/logs`).
  - ⚙️ **Ajustes y Nodo Remoto:** Modificación de parámetros del sistema y conmutación a host remoto (`POST /api/settings`, `POST /api/system/remote-host`).
- **Defensa contra Fuerza Bruta:** El sistema bloquea automáticamente la IP durante 60 segundos si se registran más de **5 intentos fallidos**, protegiendo la plataforma frente a ataques de diccionario o fuerza bruta.
- Los tokens de sesión se gestionan con expiración automática (TTL de 24 horas).

### Streaming de Logs MikroTik en Tiempo Real
- Cada conexión, bloqueo de firewall o advertencia del router aparece instantáneamente en la tabla vía **WebSocket**.
- **Filtros Rápidos:** Pestañas superiores para filtrar por tipo de acción (`DROP`, `ALLOW`, `WARNING`).
- **Búsqueda Avanzada:** Filtra en vivo por dirección IP origen/destino, puerto o protocolo (`TCP`, `UDP`, `ICMP`).
- **Pausa de Flujo:** Puedes pausar el auto-desplazamiento para inspeccionar detalladamente un paquete sospechoso sin que las nuevas líneas muevan la vista.

### Alertas del Detector de Intrusiones (Suricata IDS)
- En la zona superior se presenta un **banner de alertas críticas**:
  - Si una IP externa ejecuta escaneos de puertos (*Port Scans*), ataques de denegación de servicio o intentos de explotación conocidos (Log4j, EternalBlue, etc.), Suricata dispara una alerta en tiempo real con su identificador de regla y CVE asociado.
  - Dispones de un botón **Test Alert** para comprobar que el mecanismo de alerta visual funciona correctamente.

### Mapa Mundial GeoIP de Tráfico
- Un mapa vectorial interactivo geolocaliza las direcciones IP públicas registradas en los logs:
  - Las líneas rojas corresponden a tráfico malicioso o bloqueado por el firewall en el perímetro.
  - Las líneas cian representan tráfico legítimo saliente o establecido hacia servidores autorizados.

---

## 💡 3. DomoHub Tapo — Control Domótico Local (Puerto 8085)

**DomoHub** es el panel de control domótico para dispositivos inteligentes **TP-Link Tapo**.

![DomoHub Preview](img/domohub_preview.jpg)

### Operación 100% Local (Protocolo Cifrado KLAP)
- A diferencia de la app oficial, DomoHub se comunica con los dispositivos **exclusivamente por la red local** utilizando el protocolo inverso **KLAP** con cifrado simétrico AES-CBC.
- **Ventaja:** Funciona con latencia prácticamente nula (< 30 ms) y **sigue funcionando con total normalidad aunque la conexión a Internet sufra una avería**.

### Control de Iluminación Inteligente (Tapo L530)
- **Interruptor Maestro:** Conmuta encendido/apagado con un solo clic.
- **Rueda de Color RGB:** Selector cromático de 360° para elegir cualquier tonalidad.
- **Temperatura de Color:** Selector de luz blanca, desde tonos cálidos acogedores (2500K) hasta luz fría de concentración (6500K).
- **Control de Brillo:** Deslizador porcentual fluido del 1% al 100%.

### Monitoreo Energético y Enchufes (Tapo P100 / P110)
- **Control Remoto de Enchufes:** Conmuta electrodomésticos, ordenadores o cargadores.
- **Medición de Potencia Activa (P110):** Gráfico interactivo que muestra la potencia eléctrica consumida en tiempo real en vatios (**W**) para detectar consumos fantasma.

### Escenas Rápidas
Botones en el pie de página para cambiar el ambiente con un solo toque:
- 🎬 **Cine:** Luces al 15% en tono cálido tenue.
- 📖 **Lectura:** Iluminación neutral al 80% que protege la vista.
- 🌙 **Buenas Noches:** Apaga todas las luminarias y enchufes secundarios de una sola vez.
- ⚡ **Modo Trabajo:** Luz blanca fría intensa al 100%.

---

## 📡 4. JRDB VulnRadar / CVE Radar (Puerto 8086)

**VulnRadar** es un radar de ciberseguridad proactivo que monitoriza catálogos globales de vulnerabilidades críticas (**CISA KEV** y **GitHub Security Advisories**) y las cruza automáticamente con las tecnologías reales de tu infraestructura (MikroTik, Linux, Docker, MongoDB, Node.js, etc.).

![CVE Radar Preview](img/cveradar_preview.jpg)

### Radar de Amenazas y Explotación Activa (CISA KEV)
- **Insignia CISA KEV ACTIVE:** Destaca vulnerabilidades que **están siendo activamente explotadas por atacantes** en la red.
- **Etiqueta "Afecta a mi entorno":** Filtra automáticamente los fallos de seguridad que comprometen el software o hardware de tu red local.
- **Puntuación CVSS 3.1:** Colores intuitivos desde Bajo (azul), Medio (amarillo), Alto (naranja) hasta Crítico (rojo, 9.0 a 10.0).
- **Botón Sincronizar:** Actualiza los feeds bajo demanda (con protección de cooldown de 30 segundos).

---

### 🎙️ Integración con Siri & Atajos de iOS (Boletín Hablado)

Puedes pedirle a tu **iPhone, iPad o Apple Watch** que te lea tu boletín diario de ciberseguridad mediante voz con Siri.

#### Pasos para Crear el Atajo en iPhone / iPad:
1. Abre la app **Atajos** (*Shortcuts*) en iOS.
2. Pulsa en el botón **`+`** (Crear nuevo atajo).
3. Nómbralo: **`Boletín de Seguridad`** o **`Estado del Servidor`**.
4. Añade la acción **"Obtener contenido de la URL"**:
   - URL: `http://192.168.250.118:8086/api/shortcuts/briefing?days=7`
   - Método: `GET`
5. Añade a continuación la acción **"Leer texto con voz"** (*Speak Text*):
   - Entrada: El resultado de la acción previa (*Contenido de la URL*).
   - Voz: Tu voz preferida en español (ej. Mónica o Jorge).
6. Guarda el atajo pulsando en **OK**.

> [!NOTE]
> Ahora solo di en voz alta:  
> **"Oye Siri, Boletín de Seguridad"**  
> Siri consultará a VulnRadar y te contestará con un saludo personalizado y un resumen humanizado:
> *"Buenas tardes, José Ramón. Aquí tienes tu boletín de ciberseguridad... Tu infraestructura local, incluyendo Docker y MikroTik, no presenta vulnerabilidades críticas sin parchear esta semana..."*

### Widgets JSON y Canal de Noticias RSS
- **Endpoint para Widgets iOS / Scriptable:** `http://192.168.250.118:8086/api/shortcuts/today?days=7` (devuelve JSON compacto estructurado).
- **Canal de Noticias RSS estándar:** `http://192.168.250.118:8086/feed.xml` (añadible a lectores de noticias como Feedly o NetNewsWire).

---

## 🎬 5. Stremio Streaming Server (Puerto 11470)

El contenedor `stremio-server` opera un nodo multimedia y de almacenamiento en caché en la red local:
- **Propósito:** Almacena en buffer y gestiona la caché de contenidos (`./stremio-cache`), acelerando la reproducción.
- **Configuración:** En la aplicación cliente de Stremio en tu PC o Smart TV, indica en los ajustes de servidor de streaming la dirección `http://localhost:11470` o la IP de tu servidor `http://192.168.250.118:11470` para reproducir contenido sin cortes.

---

## ❓ Preguntas Frecuentes y Diagnóstico (FAQ)

### ¿Cómo sé si todos los microservicios están saludables?
Ejecuta en la terminal de tu anfitrión:
```bash
docker compose ps
```
Todos los contenedores deben figurar como `Up (healthy)`. También puedes consultar la sonda de salud directamente desde el navegador o mediante `curl`:
```bash
curl http://localhost/api/health
curl http://localhost:8080/api/health
curl http://localhost:8085/api/health
curl http://localhost:8086/api/health
```

### ¿Qué hago si un contenedor se queda en estado detenido o error?
1. Abre el **JRDB Operations Hub** en [http://localhost](http://localhost).
2. Localiza el servicio en la tabla de contenedores y pulsa en el botón **Ver Logs** (icono de documento) para leer el error.
3. Pulsa en el botón **Reiniciar** (icono circular).

### ¿Cómo cambio contraseñas o datos del entorno?
Edita el archivo `.env` en la raíz de `Fase1`:
```bash
# Cambiar contraseña de OmniVision, nombre de usuario o IP de router
nano .env  # o con Notepad en Windows
```
Tras editar `.env`, aplica los cambios con:
```bash
docker compose up -d
```

### ¿Por qué obtengo un error 403 Forbidden o 404 al solicitar ciertas rutas?
El ecosistema incorpora un escudo defensivo proactivo contra escaneos y reconocimiento no autorizado:
- Las peticiones hacia ficheros ocultos o confidenciales (`/.env`, `/.git`, `*.conf`, `*.bak`, `docker*`) son interceptadas y bloqueadas de inmediato con un **HTTP 403 Forbidden**.
- Las rutas de escáneres habituales (`/swagger*`, `/actuator*`, `/wp-*`, `/admin`) son rechazadas con **HTTP 404 Not Found**.
- Las rutas del frontend SPA en DomoHub están acotadas a la raíz (`/`), retornando 404 estricto para rutas no existentes.

### ¿El stack consume muchos recursos en mi equipo?
No. Cada contenedor tiene techos estrictos de CPU y memoria física en `docker-compose.yml`. El consumo conjunto promedio de todo el ecosistema en reposo es inferior a 450 MB de memoria RAM.

---
*Manual de usuario y operación cotidiana para JRDB Local Services (Fase 1).*
