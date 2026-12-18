#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"

if ! command -v "${PYTHON_BIN}" >/dev/null 2>&1; then
  if command -v python >/dev/null 2>&1; then
    PYTHON_BIN="python"
  fi
fi

usage() {
  cat <<'EOF'
Usage: run_vps_shield.sh [MODE] [ARGS...]

Modes:
  --audit <snapshot.json>       Run aaPanel & VPS security audit
  --scan <webroot_dir>          Run webshell & exposed secret scan
  --waf <stack> [extra_flags]   Build Nginx Layer-7 WAF config (nodejs|php|wordpress|static)
  --logs <access.log>           Analyze access log for CC flood, 404 scan, SQLi/XSS
EOF
}

if [[ $# -lt 1 ]]; then
  usage
  exit 1
fi

MODE="$1"
shift

case "${MODE}" in
  --audit)
    TARGET="${1:-${ROOT_DIR}/templates/sample-aapanel-snapshot.json}"
    shift || true
    "${PYTHON_BIN}" "${SCRIPT_DIR}/aapanel_vps_auditor.py" --input "${TARGET}" "$@"
    ;;
  --scan)
    TARGET="${1:?Missing webroot directory for --scan}"
    shift
    "${PYTHON_BIN}" "${SCRIPT_DIR}/webshell_malware_scanner.py" --scan "${TARGET}" "$@"
    ;;
  --waf)
    STACK="${1:-nodejs}"
    shift || true
    node "${SCRIPT_DIR}/nginx_waf_config_builder.ts" --stack "${STACK}" "$@"
    ;;
  --logs)
    TARGET="${1:-${ROOT_DIR}/templates/sample-attack-access.log}"
    shift || true
    node "${SCRIPT_DIR}/access_log_threat_analyzer.js" --input "${TARGET}" "$@"
    ;;
  -h|--help)
    usage
    ;;
  *)
    echo "Unknown mode: ${MODE}" >&2
    usage
    exit 1
    ;;
esac
