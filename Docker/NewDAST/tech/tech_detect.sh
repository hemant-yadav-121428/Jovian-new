#!/bin/bash

set -e

# Configuration
OUTPUT_DIR="${OUTPUT_DIR:-/app/output}"
LOG_FILE="${LOG_FILE:-/app/dast_scan.log}"
WEBANALYZE_BINARY="${WEBANALYZE_BINARY:-/root/go/bin/webanalyze}"

# Logging function
log() {
  local timestamp
  timestamp=$(date '+%Y-%m-%d %H:%M:%S')
  echo "[$timestamp] [Tech Detect] $1" | tee -a "$LOG_FILE"
}

# Check dependencies
check_dependencies() {
  local tools=("$WEBANALYZE_BINARY" "grep" "paste")
  for tool in "${tools[@]}"; do
    if ! command -v "$(basename "$tool")" &> /dev/null; then
      log "[!] Error: $tool is not installed or not in PATH"
      exit 1
    fi
  done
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
TECH_DIR="$OUTPUT_DIR/tech_detect"
TECH_LOG="$TECH_DIR/webanalyze_output.txt"
CMS_FILE="$TECH_DIR/detected_cms.txt"
mkdir -p "$TECH_DIR"
chmod 755 "$TECH_DIR"

# Check dependencies
check_dependencies

log "[*] Detecting technologies for $TARGET using Webanalyze..."

# Run webanalyze
if ! "$WEBANALYZE_BINARY" -host "$TARGET" > "$TECH_LOG" 2> "$TECH_DIR/webanalyze_errors.log"; then
  log "[!] Error: webanalyze failed. See $TECH_DIR/webanalyze_errors.log for details"
  exit 1
fi

# Validate output
if [ ! -s "$TECH_LOG" ]; then
  log "[!] Error: webanalyze produced no output"
  exit 1
fi

# Detect CMS (case-insensitive)
CMS=$(grep -iE "WordPress|Joomla|Drupal|Magento" "$TECH_LOG" | sort -u | paste -sd ",")

if [ -n "$CMS" ]; then
  echo "$CMS" > "$CMS_FILE"
  log "[+] CMS detected: $CMS"
else
  echo "None" > "$CMS_FILE"
  log "[*] No CMS detected"
fi

log "[*] Technology detection completed. Results saved to $TECH_LOG and $CMS_FILE"
exit 0