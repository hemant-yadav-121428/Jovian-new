#!/bin/bash

set -e
source utils/helpers.sh

TARGET=$(cat config/target.txt)

if [ -z "$TARGET" ]; then
  echo "[!] Target URL missing in config/target.txt"
  exit 1
fi

banner "Starting DAST Framework for $TARGET"


bash scan/zap_scan.sh "$TARGET"
bash tech/tech_detect.sh "$TARGET"
bash scan/cms_scan.sh "$TARGET"
#bash crawl/crawl.sh "$TARGET"
#bash fuzz/fuzz.sh "$TARGET"
#bash scan/nuclei_scan.sh "$TARGET"
#bash scan/dalfox_scan.sh "$TARGET"

echo "[*] Running NucleiFuzzer for automated crawling + nuclei DAST..."
nf -d "$TARGET" -o output/nucleifuzzer

#jq -s '.' output/zap_output/zap_alerts.txt output/nuclei_output/nuclei.json output/dalfox_output/dalfox.json > reports/combined.json

#jq -s '.'  output/dalfox_output/dalfox.json > reports/combined.json

echo "[*] All scan results combined in: reports/combined.json"
banner "DAST Completed Successfully"
