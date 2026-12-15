# Run core-api locally on Windows (outside Docker).
# Needs MongoDB reachable at MONGODB_URI (e.g. `docker compose up -d mongo`)
# and a .env in this folder (copy ../../.env.example; set MONGODB_URI=mongodb://localhost:27017/).
Set-Location $PSScriptRoot

if (-not (Test-Path -Path "./.venv")) {
    python -m venv .venv
}

& ./.venv/Scripts/Activate.ps1
pip install -r requirements.txt
python app.py
