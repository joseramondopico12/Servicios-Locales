#!/usr/bin/env bash
# =============================================================================
# SCRIPT INICIALIZADOR Y PROVISIONADOR DE WAZUH (TEST & PROD READY)
# Aplica configuraciones en caliente que requieren Wazuh activo:
# 1. Habilitación de Syslog Remoto (UDP 514) para MikroTik / Switches / Routers
# 2. Configuración de reglas personalizadas (MikroTik RouterOS)
# 3. Verificación de permisos y recarga del Manager
# =============================================================================

set -euo pipefail

CONTAINER_NAME="${WAZUH_MANAGER_CONTAINER:-wazuh.manager}"
NETWORK_CIDR="${NETWORK_CIDR:-192.168.1.0/24}"

echo "=== [1/4] Comprobando estado del contenedor ${CONTAINER_NAME} ==="
if ! docker ps --format '{{.Names}}' | grep -q "^${CONTAINER_NAME}$"; then
  echo "Error: El contenedor ${CONTAINER_NAME} no está en ejecución."
  echo "Levántalo primero con: docker compose up -d"
  exit 1
fi

echo "=== [2/4] Verificando e inyectando bloque Syslog y Vulnerability Detection ==="
docker exec -i -u 0 "${CONTAINER_NAME}" bash -c "
# 1. Configurar Syslog UDP si no existe
if ! grep -q '<connection>syslog</connection>' /var/ossec/etc/ossec.conf; then
  echo 'Añadiendo configuración de Syslog UDP...'
  sed -i '/<\/ossec_config>/i \
  <remote>\
    <connection>syslog</connection>\
    <port>514</port>\
    <protocol>udp</protocol>\
    <allowed-ips>${NETWORK_CIDR}</allowed-ips>\
  </remote>' /var/ossec/etc/ossec.conf
  echo 'Syslog UDP configurado en /var/ossec/etc/ossec.conf.'
else
  echo 'Syslog UDP ya estaba presente en ossec.conf.'
fi

# 2. Habilitar Vulnerability Detection e Index Status con Cluster Name correcto
if grep -q '<vulnerability-detection>' /var/ossec/etc/ossec.conf; then
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s/<enabled>no<\/enabled>/<enabled>yes<\/enabled>/' /var/ossec/etc/ossec.conf
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s/<index-status>no<\/index-status>/<index-status>yes<\/index-status>/' /var/ossec/etc/ossec.conf
  echo 'Vulnerability Detection e index-status habilitados en ossec.conf.'
else
  sed -i '/<\/ossec_config>/i \
  <vulnerability-detection>\
    <enabled>yes</enabled>\
    <index-status>yes</index-status>\
    <feed-update-interval>60m</feed-update-interval>\
  </vulnerability-detection>' /var/ossec/etc/ossec.conf
  echo 'Vulnerability Detection inyectado y habilitado.'
fi

# 2.5 Inyectar Decodificador de MikroTik Firewall
cat << "EOF" > /var/ossec/etc/decoders/local_decoder.xml
<!-- Decodificador personalizado para Logs de Firewall MikroTik RouterOS -->
<decoder name="mikrotik-firewall">
  <prematch>^BL-SSH|^BL-Winbox|^BL-WWW|^BL-PORTSCAN</prematch>
</decoder>

<decoder name="mikrotik-firewall-fields">
  <parent>mikrotik-firewall</parent>
  <regex offset="after_parent">proto \w+ \(\w+\), (\S+):(\d+)->\S+:(\d+)</regex>
  <order>srcip, srcport, dstport</order>
</decoder>
EOF
chown wazuh:wazuh /var/ossec/etc/decoders/local_decoder.xml
chmod 640 /var/ossec/etc/decoders/local_decoder.xml

# 3. Asegurar nombre de cluster alineado con Wazuh Dashboard
sed -i 's|<name>wazuh</name>|<name>wazuh.manager</name>|g' /var/ossec/etc/ossec.conf
"

echo "=== [3/4] Asegurando directorio y reglas locales en el Manager ==="
docker exec -i -u 0 "${CONTAINER_NAME}" bash -c '
mkdir -p /var/ossec/etc/rules
cat << "EOF" > /var/ossec/etc/rules/local_rules.xml
<!-- Reglas personalizadas locales para Wazuh -->
<group name="syslog,mikrotik,">

  <!-- 1. Fallo de login en MikroTik (por hostname mkJoseRamon) -->
  <rule id="100060" level="7">
    <if_sid>2501</if_sid>
    <hostname>mkJoseRamon</hostname>
    <description>MikroTik (mkJoseRamon): Fallo de autenticación en RouterOS</description>
    <mitre>
      <id>T1110</id>
    </mitre>
    <group>authentication_failed,mikrotik,</group>
  </rule>

  <!-- 2. Login exitoso en horario habitual de 15:00 a 21:00 -->
  <rule id="100062" level="5">
    <if_sid>2501</if_sid>
    <hostname>mkJoseRamon</hostname>
    <match>logged in</match>
    <description>MikroTik (mkJoseRamon): Inicio de sesión exitoso en RouterOS</description>
    <mitre>
      <id>T1078</id>
    </mitre>
    <group>authentication_success,mikrotik,</group>
  </rule>

  <!-- 2.1 Login exitoso FUERA DE HORARIO (antes de 15:00 o después de 21:00) -->
  <rule id="100063" level="9">
    <if_sid>100062</if_sid>
    <time>9 pm - 3 pm</time>
    <description>MikroTik (mkJoseRamon): ⚠️ ALERTA: Inicio de sesión exitoso FUERA DE HORARIO</description>
    <mitre>
      <id>T1078</id>
    </mitre>
    <group>authentication_success,mikrotik,anomalous_login,</group>
  </rule>

  <!-- 3. Escaneo de Puertos Activo / Port Scan -->
  <rule id="100071" level="8">
    <match>BL-PORTSCAN</match>
    <description>MikroTik: Escaneo de puertos (Port Scan) bloqueado por Firewall</description>
    <mitre>
      <id>T1046</id>
    </mitre>
    <group>firewall_drop,mikrotik,port_scan,</group>
  </rule>

  <!-- 4. Bloqueos de Perímetro para el Contador del Informe Diario (Nivel 4) -->
  <rule id="100070" level="4">
    <decoded_as>mikrotik-firewall</decoded_as>
    <description>MikroTik: Bloqueo de perímetro registrado por Firewall</description>
    <group>firewall_drop,mikrotik,connection_attempt,</group>
  </rule>

  <!-- 5. Conexión de Usuario VPN (L2TP / WireGuard) (Nivel 7) -->
  <rule id="100080" level="7">
    <match>connected|wireguard: peer</match>
    <description>MikroTik: Conexión de usuario establecida por VPN</description>
    <group>vpn,mikrotik,connection,</group>
  </rule>

  <!-- 6. NUEVO DISPOSITIVO DINÁMICO NO REGISTRADO EN LAN (Nivel 8) -->
  <rule id="100081" level="8">
    <match>NUEVO-DISPOSITIVO-LAN</match>
    <description>MikroTik: 🚨 NUEVO dispositivo dinámico no registrado en LAN</description>
    <group>dhcp,mikrotik,new_device,</group>
  </rule>

  <!-- 7. Caída de Enlace Fibra WAN DIGI (Nivel 9) -->
  <rule id="100082" level="9">
    <match>pppoe-out-DIGI: disconnected|01-Internet: link down</match>
    <description>MikroTik: 🚨 Caída de conexión a Internet (Enlace DIGI WAN Down)</description>
    <group>interface,mikrotik,wan_down,</group>
  </rule>

  <!-- 8. Recuperación de Enlace Fibra WAN DIGI (Nivel 7) -->
  <rule id="100083" level="7">
    <match>pppoe-out-DIGI: connected|01-Internet: link up</match>
    <description>MikroTik: 🟢 Conexión a Internet restablecida (Enlace DIGI WAN Up)</description>
    <group>interface,mikrotik,wan_up,</group>
  </rule>

</group>
EOF

chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
chmod 640 /var/ossec/etc/rules/local_rules.xml
'

echo "=== [4/4] Validando sintaxis y reiniciando Wazuh Manager ==="
docker exec -i "${CONTAINER_NAME}" /var/ossec/bin/wazuh-control restart

echo "================================================================="
echo "✅ Inicialización completada con éxito."
echo "Wazuh Manager está escuchando Syslog en UDP 514 (mapeado al host en 15140)."
echo "Reglas de MikroTik cargadas y operativas."
echo "================================================================="

