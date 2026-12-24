#!/usr/bin/env bash
# Builds scamlens-lambda.zip: ONE Lambda that serves the website AND the API.
# Upload it in the Lambda console. No CLI, SAM or CloudFront needed.
set -euo pipefail
cd "$(dirname "$0")"

rm -rf .pkg scamlens-lambda.zip
mkdir -p .pkg/site
cp backend/app.py backend/rules.py .pkg/
cp frontend/index.html frontend/style.css frontend/app.js .pkg/site/
# Empty string = same origin: the page calls /analyze on the URL it was loaded from.
printf '// Same-origin: site and API are served by the same Lambda.\nwindow.SCAMLENS_API = "";\n' > .pkg/site/config.js
(cd .pkg && python3 -c "
import zipfile, os
with zipfile.ZipFile('../scamlens-lambda.zip', 'w', zipfile.ZIP_DEFLATED) as z:
    for root, _, files in os.walk('.'):
        for f in sorted(files):
            p = os.path.join(root, f)
            z.write(p, os.path.relpath(p, '.'))
")
rm -rf .pkg
echo "Built scamlens-lambda.zip"
python3 -c "import zipfile;z=zipfile.ZipFile('scamlens-lambda.zip');[print(' ',i.filename,i.file_size) for i in z.infolist()]"
