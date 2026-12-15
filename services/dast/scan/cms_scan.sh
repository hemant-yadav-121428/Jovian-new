#!/bin/bash

set -e

# Configuration
OUTPUT_DIR="${OUTPUT_DIR:-/app/output}"
LOG_FILE="${LOG_FILE:-/app/dast_scan.log}"
CMSEEK_BINARY="${CMSEEK_BINARY:-/opt/cmseek/venv/bin/python /opt/cmseek/cmseek.py}"
WPSCAN_API_TOKEN="${WPSCAN_API_TOKEN:-}"

# Logging function
log() {
  local timestamp
  timestamp=$(date '+%Y-%m-%d %H:%M:%S')
  echo "[$timestamp] [CMS Scan] $1" | tee -a "$LOG_FILE"
}

# Check dependencies
check_dependencies() {
  if ! command -v wpscan &> /dev/null; then
    log "[!] Error: wpscan is not installed"
    exit 1
  fi
  if ! command -v /opt/cmseek/venv/bin/python &> /dev/null; then
    log "[!] Error: CMSeeK Python not found at /opt/cmseek/venv/bin/python"
    exit 1
  fi
  if [ -z "$WPSCAN_API_TOKEN" ]; then
    log "[!] Error: WPSCAN_API_TOKEN environment variable not set"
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

# Set up output directories
WPSCAN_DIR="$OUTPUT_DIR/wpscan"
CMSEEK_DIR="$OUTPUT_DIR/cmseek"
CMS_FILE="$OUTPUT_DIR/tech_detect/detected_cms.txt"
mkdir -p "$WPSCAN_DIR" "$CMSEEK_DIR"
chmod -R 755 "$WPSCAN_DIR" "$CMSEEK_DIR"

# Check dependencies
check_dependencies

# Validate CMS file
if [ ! -f "$CMS_FILE" ] || [ ! -s "$CMS_FILE" ]; then
  log "[!] Warning: CMS detection file not found or empty: $CMS_FILE, skipping CMS scan"
  exit 0
fi

CMS=$(cat "$CMS_FILE")

if [ -z "$CMS" ] || [[ "$CMS" == *"No CMS detected"* ]]; then
  log "[!] Warning: No CMS detected, skipping CMS scan"
  exit 0
fi

if [[ "$CMS" == *"WordPress"* ]]; then
  log "[+] WordPress detected. Running WPScan with enumeration: users, vulnerable plugins, vulnerable themes, config backups, database exports..."
  wpscan --url "$TARGET" --enumerate u,vp,vt,cb,dbe \
       --api-token "$WPSCAN_API_TOKEN" \
       --format json --output "$WPSCAN_DIR/report.json" --update > "$WPSCAN_DIR/wpscan.log" 2>&1 || {
    if [ -s "$WPSCAN_DIR/report.json" ] && jq . "$WPSCAN_DIR/report.json" >/dev/null 2>&1; then
      log "[!] Warning: WPScan returned non-zero exit code but produced valid output. See $WPSCAN_DIR/wpscan.log for details"
    else
      log "[!] Error: WPScan failed and no valid JSON output produced. See $WPSCAN_DIR/wpscan.log for details"
      exit 1
    fi
  }
  if [ ! -s "$WPSCAN_DIR/report.json" ] || ! jq . "$WPSCAN_DIR/report.json" >/dev/null 2>&1; then
    log "[!] Error: WPScan JSON output is invalid: $WPSCAN_DIR/report.json"
    exit 1
  fi
  log "[+] WPScan completed. JSON saved: $WPSCAN_DIR/report.json"
elif [[ "$CMS" =~ (Joomla|Drupal|Magento) ]]; then
  log "[+] CMS detected: $CMS. Running CMSeeK..."
  mkdir -p "$CMSEEK_DIR"
  chmod -R 755 "$CMSEEK_DIR"
  PARSED_URL=$(echo "$TARGET" | sed -E 's|https?://||' | sed 's|/||g' | tr ':' '_')
  if ! $CMSEEK_BINARY -u "$TARGET" --batch > "$CMSEEK_DIR/cmseek.log" 2>&1; then
    log "[!] Error: CMSeeK scan failed. See $CMSEEK_DIR/cmseek.log for details"
    exit 1
  fi
  CMSEEK_RESULT_DIR="/opt/cmseek/Result/${PARSED_URL}"
  if [ -d "$CMSEEK_RESULT_DIR" ]; then
    log "[+] Copying CMSeeK results..."
    cp -r "$CMSEEK_RESULT_DIR"/* "$CMSEEK_DIR/"
  else
    log "[!] Warning: CMSeeK result directory not found for $PARSED_URL"
  fi
  log "[+] CMSeeK scan completed. Results in: $CMSEEK_DIR"
else
  log "[*] No known CMS found in file. Skipping CMS scan."
  exit 0
fi

exit 0