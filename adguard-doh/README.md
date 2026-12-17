# AdGuard Home + DoH (Quad9) + Caddy HTTPS

Stack modular e independiente para centralizar y securizar las consultas DNS de una red doméstica mediante **AdGuard Home** (interfaz web moderna y **DNS-over-HTTPS (DoH)** nativo hacia **Quad9**) y acceso web HTTPS mediante **Caddy**.

Sustituye al stack `pihole-doh` eliminando el contenedor intermedio `dnsproxy` (pasa de 3 contenedores a 2).

## Arquitectura

```text
Clientes LAN ──(DNS :53)──▶ AdGuard Home (filtrado + auditoría + DoH/DNSSEC nativo)
                                  │
                       (HTTPS :443 cifrado + DNSSEC)
                                  ▼
                         Quad9 (dns.quad9.net)

Navegador LAN ──(HTTPS :443 / HTTP :80)──▶ Caddy (TLS interno + cabeceras) ──▶ adguardhome:80 (:3000 en 1er arranque)
```

## Controles de seguridad aplicados

- **Versiones fijadas:** Imágenes con etiquetas explícitas verificadas (`adguard/adguardhome:v1.0.2`, `caddy:2.11-alpine`), sin `:latest`.
- **Gestión de secretos:** IPs y dominios parametrizados en `.env` (excluido de Git junto a `conf/`, `work/` y certificados); incluye `.env.example`. La contraseña de administrador se configura directamente en el asistente inicial (almacenada como hash bcrypt en `conf/AdGuardHome.yaml`, nunca en texto plano en Git).
- **Cifrado y autenticación DNS:** DoH nativo hacia Quad9 (`https://dns.quad9.net/dns-query`) con validación DNSSEC activa.
- **Mínimo privilegio y exposición mínima:**
  - `adguardhome` y `caddy` con `cap_drop: [ALL]`, únicamente `NET_BIND_SERVICE` y `no-new-privileges:true`.
  - Puertos HTTP directos de AdGuard Home (`3000` y `9000`) restringidos a `127.0.0.1` para forzar el acceso cifrado por Caddy (`443`).
  - Cabeceras de seguridad en Caddy (`X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy` y supresión de `Server`).
- **Healthchecks y rotación de logs:** `healthcheck` en ambos servicios, arranque ordenado con `condition: service_healthy` y límite de logs `10m` x `3` archivos por contenedor (`json-file`).

## Migración desde `pihole-doh` y despliegue

1. Si tienes `pihole-doh` en ejecución en el mismo host, páralo primero para liberar los puertos `53`, `80` y `443`:
   ```bash
   cd ../pihole-doh
   docker compose down
   ```
2. Vuelve a `adguard-doh`, copia `.env.example` a `.env` y ajusta `HOST_IP` y `ADGUARD_DOMAIN`:
   ```bash
   cd ../adguard-doh
   cp .env.example .env
   chmod 600 .env
   ```
3. Levanta el stack:
   ```bash
   docker compose up -d
   ```
4. Abre `https://<HOST_IP>` (o `https://<ADGUARD_DOMAIN>` cuando esté resuelto) para completar el **asistente inicial** de AdGuard Home:
   - **Interfaz web de administración:** deja el puerto **`80`** (todas las interfaces dentro del contenedor; Caddy lo expone por HTTPS).
   - **Servidor DNS:** deja el puerto **`53`**.
   - **Usuario y contraseña:** crea una cuenta de administrador con contraseña robusta.
   - Al finalizar, Caddy detectará automáticamente que el puerto `80` está activo y te redirigirá al panel principal.
5. Comprueba la resolución DNS y DNSSEC:
   ```bash
   nslookup google.com <HOST_IP>
   nslookup dnssec-failed.org <HOST_IP>   # Debe devolver SERVFAIL tras activar DNSSEC
   ```

## Configuración recomendada en AdGuard Home

- **Upstream DNS (DoH Quad9 + DNSSEC)** (*Configuración → Configuración de DNS*):
  - **Servidores DNS upstream:** `https://dns.quad9.net/dns-query`
  - **Servidores DNS bootstrap:** `9.9.9.9` y `149.112.112.112`
  - Activar **Habilitar DNSSEC**.
- **Resolución inversa de clientes LAN (Conditional Forwarding)** (*Configuración → Configuración de DNS → Servidores DNS privados inversos*):
  - Añadir la IP de tu router/DHCP (ej. `192.168.1.1`) y activar **Usar resolutores DNS inversos privados** para ver nombres de dispositivos en el *Registro de consultas*.
- **Listas de bloqueo** (*Filtros → Listas de bloqueo DNS → Añadir lista*):
  - Amenazas/*phishing* (Hagezi TIF): `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/tif.txt`
  - Anuncios y rastreadores (Hagezi Multi): `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/multi.txt`
- **Dominio local** (*Filtros → Reescrituras DNS → Añadir*):
  - Dominio: `<ADGUARD_DOMAIN>` (ej. `adguard.casa`) → Respuesta: `<HOST_IP>`.

## Copias de seguridad y restauración

Incluye el script [`backup.sh`](./backup.sh) para respaldar y restaurar `conf/AdGuardHome.yaml` y `.env` de forma segura (con permisos `600`, validación contra *path traversal* y copia preventiva antes de restaurar):

```bash
chmod +x backup.sh

# Menú interactivo
./backup.sh

# Crear copia manual (se guarda en ~/backups-adguard por defecto)
./backup.sh crear

# Restaurar una copia
./backup.sh restaurar ~/backups-adguard/backup-adguard-YYYY-MM-DD_HHMMSS.tar.gz
```
