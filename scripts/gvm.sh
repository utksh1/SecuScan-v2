#!/usr/bin/env bash
set -euo pipefail

# Manage a local Greenbone Community Edition stack for SecuScan development.
# Greenbone owns and publishes the compose file and images used here.

DATA_DIR="${SECUSCAN_GVM_DIR:-$HOME/greenbone-community-edition}"
COMPOSE_FILE="$DATA_DIR/compose.yaml"
COMPOSE_URL="https://greenbone.github.io/docs/latest/_static/compose.yaml"

usage() {
  cat <<'USAGE'
Usage: scripts/gvm.sh <setup|start|stop|status|logs|update>

Commands:
  setup   Download Greenbone's compose file, pull official images, and start GVM
  start   Start the existing GVM stack
  stop    Stop the stack and preserve its data
  status  Show service status
  logs    Follow service logs (Ctrl-C to stop following)
  update  Refresh Greenbone's compose file and images, then restart the stack

Set SECUSCAN_GVM_DIR to store the compose file in another directory.
USAGE
}

require_runtime() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "Docker CLI not found. Install Docker Desktop/Engine with Compose first." >&2
    exit 1
  fi
  if ! docker info >/dev/null 2>&1; then
    echo "Docker daemon is not running. Start Docker Desktop/OrbStack, then retry." >&2
    exit 1
  fi
  if ! docker compose version >/dev/null 2>&1; then
    echo "Docker Compose v2 is required (docker compose)." >&2
    exit 1
  fi
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

pull_images() {
  # The stack includes very large feed images; a small pull fan-out is more
  # reliable on workstations and avoids saturating the connection with layers.
  docker compose --parallel 2 -f "$COMPOSE_FILE" pull
}

ensure_admin_password() {
  local password_file="$DATA_DIR/admin-password.txt"
  if [[ -f "$password_file" ]]; then
    chmod 600 "$password_file"
    echo "Keeping the existing GVM admin password in $password_file"
    return
  fi
  if ! command -v openssl >/dev/null 2>&1; then
    echo "openssl is required to create a local GVM admin password." >&2
    exit 1
  fi

  local gvm_admin_secret
  gvm_admin_secret="$(openssl rand -hex 32)"
  local attempt
  for attempt in {1..30}; do
    if compose exec -T -u gvmd gvmd gvmd --user=admin --new-password="$gvm_admin_secret" >/dev/null 2>&1; then
      (umask 077; printf '%s\n' "$gvm_admin_secret" > "$password_file")
      chmod 600 "$password_file"
      echo "Generated a unique GVM admin password and saved it in $password_file (mode 0600)."
      return
    fi
    sleep 2
  done

  echo "GVM started, but its admin password could not be rotated yet." >&2
  echo "Change it with the command in docs/GVM_SETUP.md before using the UI." >&2
  exit 1
}

download_compose() {
  mkdir -p "$DATA_DIR"
  local tmp="$COMPOSE_FILE.tmp"
  curl --fail --location --silent --show-error "$COMPOSE_URL" --output "$tmp"
  if ! head -n 1 "$tmp" | grep -q '^name:'; then
    rm -f "$tmp"
    echo "Downloaded file did not look like Greenbone's compose.yaml; refusing to use it." >&2
    exit 1
  fi
  mv "$tmp" "$COMPOSE_FILE"
  chmod 600 "$COMPOSE_FILE"
  echo "Saved Greenbone compose file to $COMPOSE_FILE"
}

command_name="${1:-}"
case "$command_name" in
  setup)
    require_runtime
    command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 1; }
    download_compose
    pull_images
    compose up -d
    ensure_admin_password
    echo
    echo "Greenbone is starting. The initial feed import can take a long time."
    echo "Open https://127.0.0.1 after the feeds and scan configuration finish loading."
    echo "Use the password saved in $DATA_DIR/admin-password.txt for the admin login."
    ;;
  start|stop|status|logs)
    require_runtime
    if [[ ! -f "$COMPOSE_FILE" ]]; then
      echo "No compose file at $COMPOSE_FILE. Run scripts/gvm.sh setup first." >&2
      exit 1
    fi
    case "$command_name" in
      start) compose up -d ;;
      stop) compose stop ;;
      status) compose ps ;;
      logs) compose logs --follow ;;
    esac
    ;;
  update)
    require_runtime
    command -v curl >/dev/null 2>&1 || { echo "curl is required." >&2; exit 1; }
    download_compose
    pull_images
    compose up -d
    ensure_admin_password
    ;;
  -h|--help|help) usage ;;
  *) usage >&2; exit 2 ;;
esac
