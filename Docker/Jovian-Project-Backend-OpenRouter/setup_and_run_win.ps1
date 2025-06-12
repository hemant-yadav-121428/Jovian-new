
# Check if 'venv' folder exists
if (!(Test-Path -Path "./venv")) {
    # Create a virtual environment named 'venv'
    python -m venv .venv
}

# Activate the virtual environment
& ./venv/Scripts/Activate.ps1

# Install packages from 'requirements.txt'
pip install -r requirements.txt

# Run 'app.py' using Flask
python app.py
