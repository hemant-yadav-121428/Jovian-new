#!/bin/bash

set -e

# Configuration
OUTPUT_DIR="${OUTPUT_DIR:-/app/output}"
LOG_FILE="${LOG_FILE:-/app/dast_scan.log}"
ZAP_BINARY="${ZAP_BINARY:-/opt/zap/zap.sh}"
CMSEEK_BINARY="${CMSEEK_BINARY:-/opt/cmseek/venv/bin/python /opt/cmseek/cmseek.py}"
WEBANALYZE_BINARY="${WEBANALYZE_BINARY:-/root/go/bin/webanalyze}"

# Scan status directory
SCAN_STATUS_DIR="$OUTPUT_DIR/scan_status"
mkdir -p "$SCAN_STATUS_DIR"

# Logging function
log() {
  local timestamp
  timestamp=$(date '+%Y-%m-%d %H:%M:%S')
  echo "[$timestamp] $1" | tee -a "$LOG_FILE"
}

banner() {
  log "========================================"
  log "$1"
  log "========================================"
}

# --------- MAIN ENTRY ---------

# Validate URL argument
TARGET="$1"
SCAN_ID="$2"

if [ -z "$TARGET" ]; then
  echo "[!] Error: No target URL passed as argument" >&2
  exit 1
fi

if [ -z "$SCAN_ID" ]; then
  echo "[!] Error: No scan ID passed as argument" >&2
  exit 1
fi

STATUS_FILE="$SCAN_STATUS_DIR/${SCAN_ID}.json"

# Write initial status
echo "{\"status\": \"running\", \"target\": \"$TARGET\"}" > "$STATUS_FILE"

# Sanitize and validate URL
TARGET=$(echo "$TARGET" | tr -d ';|&')

if ! [[ "$TARGET" =~ ^https?:// ]]; then
  echo "[!] Error: Invalid URL format: $TARGET" >&2
  echo "{\"status\": \"error\", \"error\": \"Invalid URL format\"}" > "$STATUS_FILE"
  exit 1
fi

# Initialize log
> "$LOG_FILE"
banner "Starting DAST Framework for $TARGET"

# Dependency checks
check_dependencies() {
  local tools=("jq" "nf" "$WEBANALYZE_BINARY" "$ZAP_BINARY" "wpscan" "python3")
  for tool in "${tools[@]}"; do
    if ! command -v "$(basename "$tool")" &> /dev/null; then
      log "[!] Error: $tool is not installed or not in PATH"
      echo "{\"status\": \"error\", \"error\": \"$tool not installed\"}" > "$STATUS_FILE"
      exit 1
    fi
  done
  if ! /opt/cmseek/venv/bin/python -c "import xmltodict, requests, urllib3" &> /dev/null; then
    log "[!] Error: Required Python modules not installed in /opt/cmseek/venv"
    echo "{\"status\": \"error\", \"error\": \"Python modules missing\"}" > "$STATUS_FILE"
    exit 1
  fi
}

setup_directories() {
  mkdir -p "$OUTPUT_DIR" \
           "$OUTPUT_DIR/zap_output" "$OUTPUT_DIR/nuclei_output" \
           "$OUTPUT_DIR/wpscan" "$OUTPUT_DIR/cmseek"
  chmod -R 755 "$OUTPUT_DIR"
  log "Created output directory: $OUTPUT_DIR"
}

run_scan() {
  local script=$1
  local name=$2
  log "[*] Starting $name scan..."
  if ! bash "$script" "$TARGET"; then
    log "[!] Warning: $name scan failed, continuing"
    return 1
  fi
  log "[*] $name scan completed"
}

# Execution flow
check_dependencies
setup_directories
run_scan "tech/tech_detect.sh" "Technology Detection"
run_scan "scan/cms_scan.sh" "CMS" || true
run_scan "scan/zap_scan.sh" "ZAP" 

log "[*] Running NucleiFuzzer for automated crawling..."
if ! nf -d "$TARGET" -o "$OUTPUT_DIR/nucleifuzzer.json" > "$OUTPUT_DIR/nuclei_output/nucleifuzzer.log" 2>&1; then
  log "[!] Warning: NucleiFuzzer failed"
else
  if [ ! -s "$OUTPUT_DIR/nucleifuzzer.json" ] || ! jq . "$OUTPUT_DIR/nucleifuzzer.json" >/dev/null 2>&1; then
    log "[!] Warning: NucleiFuzzer JSON output is empty or invalid"
  else
    log "[+] NucleiFuzzer output saved"
  fi
fi

# Collect results
RESULTS="{"
if [ -f "$OUTPUT_DIR/nucleifuzzer.json" ]; then
  NUCLEI=$(cat "$OUTPUT_DIR/nucleifuzzer.json" | jq -c .)
  RESULTS="$RESULTS\"nuclei\":$NUCLEI,"
fi
if [ -f "$OUTPUT_DIR/zap_output/zap_alerts.json" ]; then
  ZAP=$(cat "$OUTPUT_DIR/zap_output/zap_alerts.json" | jq -c .)
  RESULTS="$RESULTS\"zap\":$ZAP,"
fi
if [ -f "$OUTPUT_DIR/tech_detect/detected_cms.txt" ]; then
  CMS=$(cat "$OUTPUT_DIR/tech_detect/detected_cms.txt" | jq -Rs .)
  RESULTS="$RESULTS\"cms_detect\":$CMS,"
fi
# Remove trailing comma and close JSON
RESULTS="${RESULTS%,}}"

# Mark scan as completed
STATUS_FILE="/app/output/scan_status/$2.json"
if [ -f "$STATUS_FILE" ]; then
    # Update status to completed
    jq '.status = "completed"' "$STATUS_FILE" > "$STATUS_FILE.tmp" && mv "$STATUS_FILE.tmp" "$STATUS_FILE"
fi

echo "{\"status\": \"completed\", \"target\": \"$TARGET\", \"results\": $RESULTS}" > "$STATUS_FILE"

# Store result in MongoDB using Python utility
python3 /app/utils/save_dast_status.py "$STATUS_FILE" "$SCAN_ID"

banner "DAST Completed Successfully"
exit 0