import os
import subprocess
import json
from uuid import uuid4
from flask import Flask, request, render_template, redirect, url_for

# Setup folders
UPLOAD_FOLDER = 'uploads'
REPORT_FOLDER = 'reports'
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

# Flask app setup
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

@app.route('/', methods=['GET', 'POST'])
def upload_file():
    if request.method == 'POST':
        file = request.files['file']
        if file:
            file_id = str(uuid4())
            filename = f"{file_id}_{file.filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)

            # Create unique output folder
            report_path = os.path.join(REPORT_FOLDER, file_id)
            os.makedirs(report_path, exist_ok=True)

            # Run OWASP Dependency-Check via Docker
            docker_cmd = [
                "docker", "run", "--rm",
                "-v", f"{os.path.abspath(UPLOAD_FOLDER)}:/src",
                "-v", f"{os.path.abspath(report_path)}:/report",
                "owasp/dependency-check",
                "--scan", f"/src/{filename}",
                "--out", "/report",
                "--format", "JSON"
            ]

            try:
                subprocess.run(docker_cmd, check=True)
            except subprocess.CalledProcessError as e:
                return f"Error running Dependency-Check: {e}"

            return redirect(url_for('show_report', file_id=file_id))

    return render_template('upload.html')


@app.route('/report/<file_id>')
def show_report(file_id):
    report_file = os.path.join(REPORT_FOLDER, file_id, "dependency-check-report.json")
    if not os.path.exists(report_file):
        return "Report not found", 404

    with open(report_file) as f:
        data = json.load(f)

    vulnerabilities = []
    for dependency in data.get('dependencies', []):
        for vuln in dependency.get('vulnerabilities', []):
            vulnerabilities.append({
                'package': dependency.get('fileName'),
                'name': vuln.get('name'),
                'severity': vuln.get('severity'),
                'description': vuln.get('description'),
                'cwe': vuln.get('cwe'),
                'cvssScore': vuln.get('cvssScore')
            })

    return render_template('dashboard.html', vulns=vulnerabilities)

if __name__ == '__main__':
    app.run(debug=True)
