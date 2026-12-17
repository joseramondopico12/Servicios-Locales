# Pi-hole + DoH (Quad9) + Caddy HTTPS

Stack modular e independiente para centralizar y securizar las consultas DNS de una red doméstica mediante **Pi-hole**, túnel cifrado **DNS-over-HTTPS (DoH)** hacia **Quad9** (`adguard/dnsproxy`) y acceso web HTTPS mediante **Caddy**.

## Arquitectura

```text
Clientes LAN ──(DNS :53)──▶ Pi-hole (filtrado + auditoría)
                                │
                          (red interna dns_net)
                                ▼
                         pihole-dnsproxy (:5053)
                                │
                     (HTTPS :443 cifrado + DNSSEC)
                                ▼
                       Quad9 (dns.quad9.net)

Navegador LAN ──(HTTPS :443 / HTTP :80)──▶ Caddy (TLS interno + redir /admin/) ──▶ pihole:80
```

## Controles de seguridad aplicados

- **Versiones fijadas:** Imágenes con etiquetas explícitas (sin `:latest`).
- **Gestión de secretos:** Contraseñas e IPs parametrizadas en `.env` (excluido de Git); incluye `.env.example`.
- **Cifrado y autenticación DNS:** DoH hacia Quad9 (`https://dns.quad9.net/dns-query`) con validación DNSSEC activa.
- **Mínimo privilegio y exposición mínima:**
  - `dnsproxy` con `cap_drop: [ALL]` y `no-new-privileges:true`, sin puertos publicados en el host.
  - Acceso HTTP directo a Pi-hole (`9000`) restringido a `127.0.0.1` para forzar el acceso cifrado por Caddy (`443`).
  - `caddy` con `cap_drop: [ALL]` + `NET_BIND_SERVICE` y `no-new-privileges:true`.
- **Rotación de logs:** Límite `10m` x `3` archivos por contenedor (`json-file`).

## Despliegue

1. Copia `.env.example` a `.env` y ajusta tus valores:
   ```bash
   cp .env.example .env
   chmod 600 .env
   ```
2. Levanta el stack:
   ```bash
   docker compose up -d
   ```
3. Comprueba la resolución DNS y DNSSEC:
   ```bash
   nslookup google.com <HOST_IP>
   nslookup dnssec-failed.org <HOST_IP>   # Debe devolver Server failed (SERVFAIL)
   ```

## Configuración recomendada en Pi-hole (`/admin/`)

- **Listas de bloqueo (*Lists*):**
  - Amenazas/*phishing* (Hagezi TIF): `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/tif.txt`
  - Anuncios y rastreadores (Hagezi Multi): `https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/domains/multi.txt`
  - Actualizar desde **Tools → Update Gravity**.
- **Conditional Forwarding (*Settings → DNS → Expert*):** añadir tu rango LAN (ej. `192.168.250.0/24`) y la IP de tu router/DHCP para resolver nombres de dispositivos en el *Query Log*.
- **Local DNS Records:** añadir `<PIHOLE_DOMAIN>` → `<HOST_IP>` para acceder por `https://<PIHOLE_DOMAIN>`.
