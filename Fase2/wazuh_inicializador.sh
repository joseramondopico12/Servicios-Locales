#!/usr/bin/env bash
# =============================================================================
# SCRIPT INICIALIZADOR Y VERIFICADOR DE WAZUH (SINGLE SOURCE OF TRUTH XML)
# Aplica configuraciones en caliente sin duplicar reglas/decodificadores:
# 1. Habilitación de Syslog Remoto (UDP 514) alineado con NETWORK_CIDR
# 2. Habilitación de Vulnerability Detection
# 3. Verificación de mikrotik_decoders.xml y mikrotik_rules.xml montados (:ro)
# 4. Validación de sintaxis de reglas con wazuh-logtest y reinicio del Manager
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

echo "=== [2/4] Verificando bloque Syslog y Vulnerability Detection en ossec.conf ==="
docker exec -i -u 0 "${CONTAINER_NAME}" bash -c "
set -euo pipefail

if ! grep -q '<connection>syslog</connection>' /var/ossec/etc/ossec.conf; then
  echo 'Añadiendo configuración de Syslog UDP (${NETWORK_CIDR})...'
  sed -i '/<\/ossec_config>/i \
  <remote>\
    <connection>syslog</connection>\
    <port>514</port>\
    <protocol>udp</protocol>\
    <allowed-ips>${NETWORK_CIDR}</allowed-ips>\
  </remote>' /var/ossec/etc/ossec.conf
else
  echo 'Syslog UDP ya estaba presente en ossec.conf.'
fi

if grep -q '<vulnerability-detection>' /var/ossec/etc/ossec.conf; then
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s/<enabled>no<\/enabled>/<enabled>yes<\/enabled>/' /var/ossec/etc/ossec.conf
  sed -i '/<vulnerability-detection>/,/<\/vulnerability-detection>/ s/<index-status>no<\/index-status>/<index-status>yes<\/index-status>/' /var/ossec/etc/ossec.conf
  echo 'Vulnerability Detection e index-status habilitados.'
else
  sed -i '/<\/ossec_config>/i \
  <vulnerability-detection>\
    <enabled>yes</enabled>\
    <index-status>yes</index-status>\
    <feed-update-interval>60m</feed-update-interval>\
  </vulnerability-detection>' /var/ossec/etc/ossec.conf
  echo 'Vulnerability Detection inyectado y habilitado.'
fi

sed -i 's|<name>wazuh</name>|<name>wazuh.manager</name>|g' /var/ossec/etc/ossec.conf
"

echo "=== [3/4] Verificando fuente única XML (sin colisiones en local_rules.xml) ==="
docker exec -i -u 0 "${CONTAINER_NAME}" bash -c '
set -euo pipefail
for f in /var/ossec/etc/decoders/mikrotik_decoders.xml /var/ossec/etc/rules/mikrotik_rules.xml; do
  if [ ! -f "$f" ]; then
    echo "Error: falta el archivo montado $f. Revisa Fase2/docker-compose.yml."
    exit 1
  fi
done

# Limpiar reglas duplicadas legadas si existieran con IDs 100060-100083 en local_rules.xml
if [ -f /var/ossec/etc/rules/local_rules.xml ] && grep -q "100060" /var/ossec/etc/rules/local_rules.xml; then
  echo "Eliminando duplicado heredado en local_rules.xml para evitar colisión de IDs 100060-100083..."
  cat << "EOF" > /var/ossec/etc/rules/local_rules.xml
<!-- Las reglas de MikroTik (100060-100083) se gestionan de forma declarativa en mikrotik_rules.xml -->
<group name="local,syslog,">
</group>
EOF
  chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
  chmod 640 /var/ossec/etc/rules/local_rules.xml
fi
'

echo "=== [4/4] Validando reglas con wazuh-logtest y reiniciando Wazuh Manager ==="
echo "Nov 30 12:00:00 mkJoseRamon BL-PORTSCAN input: in:pppoe-out out:(unknown 0), proto TCP (SYN), 203.0.113.10:51234->192.168.1.1:22, len 60" \
  | docker exec -i "${CONTAINER_NAME}" /var/ossec/bin/wazuh-logtest

docker exec -i "${CONTAINER_NAME}" /var/ossec/bin/wazuh-control restart

echo "================================================================="
echo "✅ Inicialización y validación wazuh-logtest completadas con éxito."
echo "Fuente única XML: Fase2/config/wazuh_cluster/{decoders,rules}/mikrotik_*.xml"
echo "================================================================="
