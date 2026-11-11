# 📖 Manual de Usuario y Operación Cotidiana
## Ecosistema de Servicios Locales JRDB

![Ecosistema JRDB](img/services_banner.jpg)

Bienvenido a la **Guía de Usuario** del ecosistema de servicios locales de JRDB. Este documento está diseñado para que cualquier usuario pueda interactuar, operar y aprovechar al máximo cada una de las herramientas desplegadas en el entorno local sin necesidad de conocimientos avanzados de administración de sistemas.

---

## 📑 Tabla de Contenidos
1. [Acceso General a los Servicios](#-acceso-general-a-los-servicios)
2. [JRDB Operations Hub (Puerto 80)](#-1-jrdb-operations-hub-puerto-80)
   - [Monitoreo de Salud del Servidor](#monitoreo-de-salud-del-servidor)
   - [Gestión Visual de Contenedores Docker](#gestión-visual-de-contenedores-docker)
   - [Modo Pantalla Completa (NOC / Wallboard)](#modo-pantalla-completa-noc--wallboard)
   - [Gestión de Usuarios y Seguridad](#gestión-de-usuarios-y-seguridad)
   - [Copias de Seguridad (Backups)](#copias-de-seguridad-backups)
3. [OmniVision Syslog & SIEM Center (Puerto 8080)](#-2-omnivision-syslog--siem-center-puerto-8080)
   - [Visualización de Logs en Tiempo Real](#visualización-de-logs-en-tiempo-real)
   - [Alertas del Detector de Intrusiones (Suricata IDS)](#alertas-del-detector-de-intrusiones-suricata-ids)
   - [Mapa Mundial GeoIP de Tráfico](#mapa-mundial-geoip-de-tráfico)
4. [DomoHub Tapo — Control Domótico Local (Puerto 8085)](#-3-domohub-tapo--control-domótico-local-puerto-8085)
   - [Control de Iluminación Inteligente (Tapo L530)](#control-de-iluminación-inteligente-tapo-l530)
   - [Monitoreo Energético y Enchufes (Tapo P100 / P110)](#monitoreo-energético-y-enchufes-tapo-p100--p110)
   - [Escenas Rápidas](#escenas-rápidas)
5. [JRDB VulnRadar / CVE Radar (Puerto 8086)](#-4-jrdb-vulnradar--cve-radar-puerto-8086)
   - [Consulta de Vulnerabilidades y Explotación Activa (CISA KEV)](#consulta-de-vulnerabilidades-y-explotación-activa-cisa-kev)
   - [Integración con Siri & Atajos de iOS](#integración-con-siri--atajos-de-ios)
   - [Canal de Noticias RSS](#canal-de-noticias-rss)
6. [Stremio Streaming Server (Puerto 11470)](#-5-stremio-streaming-server-puerto-11470)
7. [Preguntas Frecuentes (FAQ)](#-preguntas-frecuentes-faq)

---

## 🌐 Acceso General a los Servicios

Todos los servicios se ejecutan en tu red local. Puedes acceder a ellos desde tu ordenador anfitrión utilizando `localhost`, o desde cualquier dispositivo conectado a tu misma red local (WiFi doméstica o cable LAN) utilizando la dirección IP del servidor (por ejemplo, `192.168.88.x` o `192.168.1.x`).

| Servicio | Acceso Local (Mismo equipo) | Acceso en Red Local (LAN) | Función Principal |
| :--- | :--- | :--- | :--- |
| **JRDB Operations Hub** | [http://localhost](http://localhost) | `http://<IP_HOST>:80` | Panel maestro, monitor de hardware y lanzador |
| **OmniVision SIEM Hub** | [http://localhost:8080](http://localhost:8080) | `http://<IP_HOST>:8080` | Centro de logs RouterOS, alertas IDS y GeoIP |
| **DomoHub Tapo** | [http://localhost:8085](http://localhost:8085) | `http://<IP_HOST>:8085` | Control de luces, enchufes y telemetría de energía |
| **JRDB VulnRadar** | [http://localhost:8086](http://localhost:8086) | `http://<IP_HOST>:8086` | Ciberseguridad, alertas CISA KEV y boletín Siri |
| **Stremio Engine** | [http://localhost:11470](http://localhost:11470) | `http://<IP_HOST>:11470` | Motor multimedia y acelerador de streaming |

---

## 🖥️ 1. JRDB Operations Hub (Puerto 80)

El **Operations Hub** es la puerta de entrada a toda la plataforma. Desde aquí puedes supervisar el estado del equipo anfitrión y controlar todos los contenedores sin necesidad de abrir una consola de comandos.

![Operations Hub Preview](img/dashboard_preview.jpg)

### Monitoreo de Salud del Servidor
En la parte superior encontrarás cuatro tarjetas interactivas con gráficas de tendencia (*sparklines*) de los últimos 60 segundos:
- **CPU (Procesador):** Porcentaje de carga actual y número de núcleos lógicos activos. Si supera el 85%, la gráfica cambiará a color ámbar/rojo.
- **Memoria RAM:** Porcentaje y cantidad exacta consumida en megabytes (ej. `4.2 GB / 16.0 GB`).
- **Red I/O:** Velocidad de transferencia de subida (TX) y bajada (RX) en tiempo real, junto al volumen total transmitido.
- **Almacenamiento (Disco):** Capacidad ocupada en la partición raíz para evitar saturaciones imprevistas.
- **Uptime & Host:** Tiempo ininterrumpido que el servidor lleva encendido y su IP local actual.

> [!TIP]
> Puedes cambiar el ritmo de actualización en la esquina superior derecha: **3s**, **5s**, **10s** o **Manual**.

### Gestión Visual de Contenedores Docker
En la tabla inferior se listan todos los contenedores Docker en funcionamiento:
- **Estado en Vivo:** Indicador verde (`running`), rojo (`exited`) o amarillo (`restarting`).
- **Consumo Individual:** CPU % y RAM utilizada por cada servicio por separado.
- **Puertos:** Mapeo de puertos para saber qué puerto está atendiendo peticiones.
- **Acciones Disponibles:**
  - 🔄 **Reiniciar:** Reinicia el contenedor si detectas que no responde.
  - ⏹️ **Detener / Iniciar:** Apaga o arranca el servicio según lo necesites.
  - 📄 **Ver Logs:** Abre una ventana flotante estilo terminal con los últimos registros de ejecución en tiempo real, con botón para copiar al portapapeles.

### Modo Pantalla Completa (NOC / Wallboard)
Si tienes una tablet, pantalla táctil en la pared o monitor secundario dedicado:
1. Haz clic en el botón con el icono de pantalla completa (**Expandir**) en la barra superior.
2. El panel entrará en **Modo Kiosk / NOC**, ocultando elementos no esenciales y maximizando los indicadores visuales para una supervisión continua de un vistazo.

### Gestión de Usuarios y Seguridad
En el extremo superior derecho verás el widget de tu sesión:
- **Cambiar Contraseña:** Permite cambiar la clave de acceso de tu usuario actual.
- **Gestión de Usuarios (Solo Admin):** Puedes crear nuevas cuentas con roles `Operador` (solo ver y reiniciar) o `Admin` (control total y gestión de configuración).

### Copias de Seguridad (Backups)
El botón **Backups DB** en la barra superior te permite generar con un solo clic un archivo descargable con el volcado completo de las bases de datos de MongoDB (configuraciones, logs, historiales y cuentas de usuario) para proteger tu información ante cualquier eventualidad.

---

## 🛡️ 2. OmniVision Syslog & SIEM Center (Puerto 8080)

**OmniVision** es el centro de operaciones de seguridad (SOC) del hogar y la oficina. Recibe y analiza de manera continua los eventos generados por tu router MikroTik y la sonda de detección de intrusiones Suricata.

![OmniVision SIEM Preview](img/omnivision_preview.jpg)

### Visualización de Logs en Tiempo Real
- Cada vez que el router registra una conexión, consulta DNS o bloqueo de firewall, aparece instantáneamente en la tabla gracias a la conexión por WebSocket.
- **Barra de Búsqueda Avanzada:** Puedes filtrar al instante por:
  - Dirección IP origen o destino (ejemplo: `192.168.88.50`).
  - Acción: `allow`, `deny`, `drop`, `reject`.
  - Protocolo: `TCP`, `UDP`, `ICMP`.
- **Pausa de Flujo:** Puedes pausar el desplazamiento automático para inspeccionar un paquete o evento sospechoso con calma.

### Alertas del Detector de Intrusiones (Suricata IDS)
En la parte superior se despliega un **banner de alertas críticas**:
- Si un atacante externo realiza un escaneo de puertos, un intento de fuerza bruta SSH o intenta explotar una vulnerabilidad conocida (ej. *Log4j*, *EternalBlue*), Suricata genera una alerta clasificada por prioridad.
- Al pulsar sobre la alerta verás la regla afectada, el CVE asociado, y las IPs involucradas.

### Mapa Mundial GeoIP de Tráfico
- El mapa interactivo geolocaliza las direcciones IP públicas que intentan comunicarse con tu red.
- Las líneas rojas indican paquetes bloqueados por el firewall desde el exterior, mientras que las líneas celestes representan conexiones salientes autorizadas hacia servicios legítimos de Internet.

---

## 💡 3. DomoHub Tapo — Control Domótico Local (Puerto 8085)

**DomoHub** es el panel de control para tus dispositivos inteligentes TP-Link Tapo. Se comunica con las bombillas y enchufes **directamente en tu red local** mediante el protocolo seguro KLAP, garantizando que el control responda de inmediato y funcione incluso si Internet se cae temporalmente.

![DomoHub Preview](img/domohub_preview.jpg)

### Control de Iluminación Inteligente (Tapo L530)
- **Interruptor Maestro:** Enciende o apaga la luz con un solo toque.
- **Rueda de Color RGB:** Elige cualquier tonalidad cromática con la paleta interactiva.
- **Temperatura de Color:** Ajusta desde blanco cálido acogedor (2500K) hasta blanco frío energizante (6500K).
- **Deslizador de Brillo:** Gradúa la intensidad de luz del 1% al 100%.

### Monitoreo Energético y Enchufes (Tapo P100 / P110)
- **Control de Enchufes:** Apaga o enciende aparatos a distancia (televisión, ventiladores, equipos auxiliares).
- **Consumo en Tiempo Real (P110):** Gráfico interactivo que muestra los vatios (**W**) de consumo eléctrico en cada momento para identificar consumos fantasma.

### Escenas Rápidas
En el pie del panel encontrarás botones de activación rápida de un solo toque:
- 🎬 **Noche de Cine:** Atenúa las luces al 15% en tono cálido o azul profundo.
- 📖 **Modo Lectura:** Ajusta la iluminación a un 80% en blanco neutro para no cansar la vista.
- 🌙 **Buenas Noches:** Apaga todas las luces y enchufes secundarios de una sola vez.
- ⚡ **Modo Enfoque / Trabajo:** Luz blanca fría al 100% para máxima concentración.

---

## 📡 4. JRDB VulnRadar / CVE Radar (Puerto 8086)

**VulnRadar** es un radar de ciberseguridad proactivo que vigila de forma ininterrumpida las vulnerabilidades globales publicadas en el catálogo oficial de **CISA KEV** y **GitHub Security Advisories**, cruzándolas con las tecnologías reales que utilizas en tu red (MikroTik, Linux, Docker, MongoDB, PHP, Windows, etc.).

![CVE Radar Preview](img/cveradar_preview.jpg)

### Consulta de Vulnerabilidades y Explotación Activa (CISA KEV)
- **Insignia CISA KEV ACTIVE:** Destaca aquellas vulnerabilidades que **ya están siendo explotadas por cibercriminales** en todo el mundo.
- **Etiqueta "Afecta a mi entorno":** El sistema filtra automáticamente si el fallo afecta a alguno de los programas que tienes instalados, avisándote de la necesidad de actualizar.
- **Puntuación CVSS 3.1:** Código de colores desde Bajo (azul), Medio (amarillo), Alto (naranja) hasta Crítico (rojo, 9.0 a 10.0).

---

### 🎙️ Integración con Siri & Atajos de iOS

Puedes pedirle a tu **iPhone, iPad o Apple Watch** que te lea tu boletín diario de seguridad mediante voz sin abrir ninguna aplicación.

#### Pasos para Configurar el Atajo en iPhone / iPad:
1. Abre la app **Atajos** (*Shortcuts*) en tu dispositivo Apple.
2. Pulsa en el botón **`+`** (Crear nuevo atajo).
3. Renombra el atajo como: **`Boletín de Seguridad`** o **`Estado del Servidor`**.
4. Añade la acción **"Obtener contenido de la URL"**:
   - URL: `http://<IP_DE_TU_SERVIDOR>:8086/api/shortcuts/briefing?days=7`
   - Método: `GET`
5. Añade a continuación la acción **"Leer texto con voz"** (*Speak Text*):
   - Texto: El resultado de la acción anterior (*Contenido de la URL*).
   - Voz: Elige tu voz preferida de Siri en Español.
6. Pulsa en **OK**.

> [!NOTE]
> ¡Listo! Ahora solo tienes que decir:  
> **"Oye Siri, Boletín de Seguridad"**  
> Y Siri te responderá con un saludo personalizado (según el nombre que hayas configurado en `USER_NAME` en tu `.env`) y un resumen humanizado:
> *"Buenas tardes, Administrador. Aquí tienes tu boletín de ciberseguridad... Tu infraestructura local, incluyendo Docker y Linux, está totalmente limpia y sin alertas conocidas esta semana..."*

#### Endpoints Adicionales para Widgets y Automatizaciones:
- **Resumen JSON para Widgets de iOS:** `http://<IP_HOST>:8086/api/shortcuts/today?days=7`
- **Canal RSS (Feed XML):** `http://<IP_HOST>:8086/feed.xml` (Puedes agregarlo a lectores como Feedly, NetNewsWire o Reeder).

---

## 🎬 5. Stremio Streaming Server (Puerto 11470)

El contenedor `stremio-server` ejecuta un nodo multimedia local de alto rendimiento.
- **¿Para qué sirve?:** Descarga y gestiona la caché de contenidos multimedia en la red local (`./stremio-cache`).
- **Cómo usarlo:** Al abrir el cliente oficial de Stremio en tu ordenador o Smart TV en la misma red local, puedes configurar la conexión al servidor de streaming en `http://localhost:11470` o la IP de tu anfitrión, logrando una reproducción fluida, sin tirones y sin ocupar espacio innecesario en dispositivos móviles.

---

## ❓ Preguntas Frecuentes (FAQ)

### ¿Qué hago si un servicio no carga en el navegador?
1. Abre el **JRDB Operations Hub** en [http://localhost](http://localhost).
2. Localiza el contenedor en la tabla inferior y revisa si su estado es `running`.
3. Si está detenido o en error, haz clic en el botón **Reiniciar** (icono de flecha circular).
4. Si el problema persiste, pulsa en **Ver Logs** para leer el motivo del fallo.

### ¿Puedo cambiar la contraseña de OmniVision o del Hub?
- Sí. En el Operations Hub puedes cambiarla desde el menú de usuario arriba a la derecha. En OmniVision, la clave por defecto es administrable mediante la variable `ADMIN_PASSWORD` en el archivo `docker-compose.yml`.

### ¿Los servicios consumen muchos recursos de mi equipo?
- No. Cada contenedor tiene topes de memoria RAM y CPU estrictos asignados en Docker (por ejemplo, el Hub usa menos de 100 MB de RAM y DomoHub apenas 40 MB). Tu equipo funcionará con total fluidez.

---
*Documento mantenido para el repositorio local JRDB Services.*
