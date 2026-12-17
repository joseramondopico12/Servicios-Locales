#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
DEFAULT_BACKUP_DIR="${HOME}/backups-adguard"

usage() {
  cat <<EOF
Uso:
  $0 crear [directorio_destino]
  $0 restaurar <ruta_backup.tar.gz>
  $0                                 (menú interactivo)

Ejemplos:
  $0 crear
  $0 crear /mnt/nas/backups
  $0 restaurar ${DEFAULT_BACKUP_DIR}/backup-adguard-2026-12-17_195500.tar.gz
EOF
}

validar_archivo_backup() {
  local archivo="$1"

  if [[ ! -f "$archivo" || ! -r "$archivo" ]]; then
    echo "Error: No se puede leer el archivo '$archivo'." >&2
    exit 1
  fi

  local entradas
  if ! entradas="$(tar -tzf "$archivo" 2>/dev/null)"; then
    echo "Error: '$archivo' no es un archivo .tar.gz válido." >&2
    exit 1
  fi

  if [[ -z "$entradas" ]]; then
    echo "Error: El archivo de copia de seguridad está vacío." >&2
    exit 1
  fi

  # Validación estricta contra path traversal y archivos inesperados
  while IFS= read -r linea; do
    if [[ "$linea" == /* || "$linea" == *".."* ]]; then
      echo "Error de seguridad: Ruta no permitida dentro del backup ('$linea')." >&2
      exit 1
    fi
    case "$linea" in
      conf/AdGuardHome.yaml|.env) ;;
      *)
        echo "Error de seguridad: Archivo inesperado dentro del backup ('$linea')." >&2
        exit 1
        ;;
    esac
  done <<< "$entradas"
}

crear_backup() {
  local destino="${1:-$DEFAULT_BACKUP_DIR}"

  if [[ ! -f "${SCRIPT_DIR}/conf/AdGuardHome.yaml" ]]; then
    echo "Error: No existe '${SCRIPT_DIR}/conf/AdGuardHome.yaml'." >&2
    exit 1
  fi
  if [[ ! -f "${SCRIPT_DIR}/.env" ]]; then
    echo "Error: No existe '${SCRIPT_DIR}/.env'." >&2
    exit 1
  fi

  mkdir -p "$destino"
  chmod 700 "$destino"

  local fecha archivo
  fecha="$(date +%F_%H%M%S)"
  archivo="${destino}/backup-adguard-${fecha}.tar.gz"

  tar -czf "$archivo" -C "$SCRIPT_DIR" conf/AdGuardHome.yaml .env
  chmod 600 "$archivo"

  echo "Copia de seguridad creada correctamente:"
  ls -lh "$archivo"
  echo "Contenido verificado:"
  tar -tzf "$archivo"
}

restaurar_backup() {
  local archivo="$1"
  validar_archivo_backup "$archivo"

  echo "Vas a restaurar: $archivo"
  echo "Destino: $SCRIPT_DIR (sobrescribirá conf/AdGuardHome.yaml y .env)"
  read -r -p "¿Continuar? [s/N]: " confirmacion
  if [[ ! "$confirmacion" =~ ^[sS]$ ]]; then
    echo "Restauración cancelada."
    exit 0
  fi

  # Copia de seguridad preventiva antes de sobrescribir
  if [[ -f "${SCRIPT_DIR}/conf/AdGuardHome.yaml" && -f "${SCRIPT_DIR}/.env" ]]; then
    echo "Creando copia preventiva previa..."
    crear_backup "$DEFAULT_BACKUP_DIR" >/dev/null
  fi

  local estaba_activo=0
  if (cd "$SCRIPT_DIR" && docker compose ps --status running --services 2>/dev/null | grep -qx "adguardhome"); then
    estaba_activo=1
    echo "Deteniendo contenedor adguardhome..."
    (cd "$SCRIPT_DIR" && docker compose stop adguardhome)
  fi

  mkdir -p "${SCRIPT_DIR}/conf"
  tar -xzf "$archivo" -C "$SCRIPT_DIR"
  chmod 600 "${SCRIPT_DIR}/.env"

  if [[ "$estaba_activo" -eq 1 ]]; then
    echo "Arrancando contenedor adguardhome..."
    (cd "$SCRIPT_DIR" && docker compose start adguardhome)
  else
    echo "Restauración completada. Levanta el stack con: cd \"$SCRIPT_DIR\" && docker compose up -d"
  fi

  echo "Restauración finalizada correctamente."
}

menu_interactivo() {
  echo "=== Backup / Restauración AdGuard Home ==="
  echo "1) Crear copia de seguridad"
  echo "2) Restaurar copia de seguridad"
  echo "3) Salir"
  read -r -p "Elige una opción [1-3]: " opcion

  case "$opcion" in
    1)
      read -r -p "Directorio destino [${DEFAULT_BACKUP_DIR}]: " dir_dest
      crear_backup "${dir_dest:-$DEFAULT_BACKUP_DIR}"
      ;;
    2)
      if [[ -d "$DEFAULT_BACKUP_DIR" ]]; then
        echo "Copias disponibles en ${DEFAULT_BACKUP_DIR}:"
        ls -1t "${DEFAULT_BACKUP_DIR}"/backup-adguard-*.tar.gz 2>/dev/null || echo "  (ninguna)"
      fi
      read -r -p "Ruta completa al archivo .tar.gz: " ruta_archivo
      restaurar_backup "$ruta_archivo"
      ;;
    3)
      exit 0
      ;;
    *)
      echo "Opción no válida." >&2
      exit 1
      ;;
  esac
}

case "${1:-}" in
  "")
    menu_interactivo
    ;;
  crear)
    crear_backup "${2:-$DEFAULT_BACKUP_DIR}"
    ;;
  restaurar)
    if [[ $# -lt 2 ]]; then
      echo "Error: Debes indicar la ruta del archivo .tar.gz a restaurar." >&2
      usage
      exit 1
    fi
    restaurar_backup "$2"
    ;;
  -h|--help)
    usage
    ;;
  *)
    echo "Subcomando desconocido: $1" >&2
    usage
    exit 1
    ;;
esac
