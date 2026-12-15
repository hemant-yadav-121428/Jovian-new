#!/bin/bash

set -e

# Configuration
OUTPUT_DIR="${OUTPUT_DIR:-/app/output}"
LOG_FILE="${LOG_FILE:-/app/dast_scan.log}"
ZAP_BINARY="${ZAP_BINARY:-/opt/zap/zap.sh}"

# Logging function
log() {
  local timestamp
  timestamp=$(date '+%Y-%m-%d %H:%M:%S')
  echo "[$timestamp] [ZAP Scan] $1" | tee -a "$LOG_FILE"
}

# Check dependencies
check_dependencies() {
  if [ ! -x "$ZAP_BINARY" ]; then
    log "[!] Error: ZAP binary not found at $ZAP_BINARY or not executable"
    exit 1
  fi
}

# Read target URL
TARGET="$1"

if [ -z "$TARGET" ]; then
  log "[!] Error: No target URL provided. Usage: $0 <target_url>"
  exit 1
fi

# Sanitize target URL
TARGET=$(echo "$TARGET" | tr -d ';|&')

# Validate target URL format
if ! [[ "$TARGET" =~ ^https?:// ]]; then
  log "[!] Error: Invalid target URL format: $TARGET"
  exit 1
fi

# Set up output directory
ZAP_OUT_DIR="$OUTPUT_DIR/zap_output"
mkdir -p "$ZAP_OUT_DIR"
chmod 755 "$ZAP_OUT_DIR"

# Check dependencies
check_dependencies

log "[*] Starting ZAP scan for $TARGET..."

# Run ZAP with JSON output (supported in ZAP 2.16.1)
OUTPUT_JSON="$ZAP_OUT_DIR/zap_alerts.json"
if ! "$ZAP_BINARY" -cmd -quickurl "$TARGET" -quickout "$OUTPUT_JSON" > "$ZAP_OUT_DIR/zap.log" 2>&1; then
  log "[!] Error: ZAP scan failed. See $ZAP_OUT_DIR/zap.log for details"
  exit 1
fi

# Validate JSON output
if [ ! -s "$OUTPUT_JSON" ] || ! jq . "$OUTPUT_JSON" >/dev/null 2>&1; then
  log "[!] Error: ZAP JSON output is empty or invalid: $OUTPUT_JSON"
  exit 1
fi

log "[+] ZAP JSON saved: $OUTPUT_JSON"
log "[*] ZAP scan completed"
exit 0