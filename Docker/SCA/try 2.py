import subprocess
import json
import logging
import re
from uuid import uuid4
from datetime import datetime, timedelta
from pathlib import Path
from typing import Optional, Dict, List

from flask import Flask, request, render_template, redirect, url_for, jsonify, flash
from werkzeug.utils import secure_filename
from celery import Celery
from apscheduler.schedulers.background import BackgroundScheduler
import atexit

# Optional database imports - uncomment when ready to enable
# Optional database imports - uncomment when ready to enable
# from flask_sqlalchemy import SQLAlchemy
# from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
# from werkzeug.security import generate_password_hash, check_password_hash

# Configuration - Enhanced but keeping original structure
UPLOAD_FOLDER = os.environ.get('UPLOAD_FOLDER', 'uploads')
REPORT_FOLDER = os.environ.get('REPORT_FOLDER', 'reports')
MAX_FILE_SIZE = int(os.environ.get('MAX_FILE_SIZE', 50 * 1024 * 1024))  # 50MB
ALLOWED_EXTENSIONS = {'.jar', '.war', '.zip', '.tar', '.gz', '.json', '.xml', '.yml', '.yaml', '.pom'}
DOCKER_IMAGE = os.environ.get('DOCKER_IMAGE', 'owasp/dependency-check:8.4.0')
SCAN_TIMEOUT = int(os.environ.get('SCAN_TIMEOUT', 300))  # 5 minutes

# Setup logging - Enhancement
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(name)s %(message)s'
)
logger = logging.getLogger(__name__)

# Setup folders - Keep original
os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(REPORT_FOLDER, exist_ok=True)

# Flask app setup - Enhanced but keeping DB optional
app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'change-this-in-production')

# Database configuration - OPTIONAL (uncomment to enable)
USE_DATABASE = os.environ.get('USE_DATABASE', 'False').lower() == 'true'

if USE_DATABASE:
    # Uncomment these lines to enable database
    # app.config['SQLALCHEMY_DATABASE_URI'] = os.environ.get('DATABASE_URL', 'sqlite:///scanner.db')
    # app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
    # db = SQLAlchemy(app)
    
    # Authentication setup
    # login_manager = LoginManager()
    # login_manager.init_app(app)
    # login_manager.login_view = 'login'
    pass
else:
    db = None
    login_manager = None

# Celery setup - Enhancement
celery = Celery(
    app.name,
    broker=os.environ.get('CELERY_BROKER_URL', 'redis://localhost:6379/0'),
    backend=os.environ.get('CELERY_RESULT_BACKEND', 'redis://localhost:6379/0')
)

# Database Models - OPTIONAL (uncomment to enable)
if USE_DATABASE:
    """
    # Uncomment this section to enable database functionality
    
    class User(UserMixin, db.Model):
        id = db.Column(db.Integer, primary_key=True)
        username = db.Column(db.String(80), unique=True, nullable=False)
        email = db.Column(db.String(120), unique=True, nullable=False)
        password_hash = db.Column(db.String(120), nullable=False)
        created_at = db.Column(db.DateTime, default=datetime.utcnow)
        scans = db.relationship('ScanResult', backref='user', lazy=True)

        def set_password(self, password):
            self.password_hash = generate_password_hash(password)

        def check_password(self, password):
            return check_password_hash(self.password_hash, password)

    class ScanResult(db.Model):
        id = db.Column(db.String(36), primary_key=True)
        user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
        filename = db.Column(db.String(255), nullable=False)
        original_filename = db.Column(db.String(255), nullable=False)
        status = db.Column(db.String(20), default='pending')
        created_at = db.Column(db.DateTime, default=datetime.utcnow)
        completed_at = db.Column(db.DateTime)
        vulnerability_count = db.Column(db.Integer, default=0)
        error_message = db.Column(db.Text)
    
    @login_manager.user_loader
    def load_user(user_id):
        return User.query.get(int(user_id))
    """
    pass
else:
    # Placeholder classes for when database is disabled
    class User:
        pass
    
    class ScanResult:
        pass

# Helper functions - Enhanced validation
def get_current_user():
    """Get current user - returns None if DB is disabled"""
    if USE_DATABASE:
        # return current_user if current_user.is_authenticated else None
        return None  # Placeholder until DB is enabled
    return None

def is_authenticated():
    """Check if user is authenticated"""
    if USE_DATABASE:
        # return current_user.is_authenticated
        return False  # Placeholder until DB is enabled
    return False

def allowed_file(filename: str) -> bool:
    """Enhanced file validation"""
    return '.' in filename and Path(filename).suffix.lower() in ALLOWED_EXTENSIONS

def validate_file_size(file) -> bool:
    """File size validation"""
    file.seek(0, os.SEEK_END)
    size = file.tell()
    file.seek(0)
    return size <= MAX_FILE_SIZE

def sanitize_filename(filename: str) -> str:
    """Enhanced filename sanitization"""
    filename = secure_filename(filename)
    if not re.match(r'^[a-zA-Z0-9_.-]+$', filename):
        raise ValueError("Invalid filename characters")
    return filename

def user_owns_scan(user_id: int, scan_id: str) -> bool:
    """Check if user owns the scan - returns True if DB disabled"""
    if USE_DATABASE:
        # if not current_user.is_authenticated:
        #     return False
        # scan = ScanResult.query.filter_by(id=scan_id, user_id=user_id).first()
        # return scan is not None
        return True  # Placeholder - allow access when DB disabled
    return True  # Allow access when no authentication

# In-memory scan tracking when DB is disabled
scan_status_memory = {}  # Format: {scan_id: {'status': 'pending', 'created_at': datetime, ...}}

def update_scan_status(scan_id: str, status: str, error_message: str = None, vuln_count: int = 0):
    """Update scan status - uses DB if enabled, memory if not"""
    if USE_DATABASE:
        # scan = ScanResult.query.get(scan_id)
        # if scan:
        #     scan.status = status
        #     if error_message:
        #         scan.error_message = error_message
        #     if status == 'completed':
        #         scan.completed_at = datetime.utcnow()
        #         scan.vulnerability_count = vuln_count
        #     db.session.commit()
        pass  # Placeholder until DB is enabled
    else:
        # Use in-memory storage
        if scan_id not in scan_status_memory:
            scan_status_memory[scan_id] = {
                'status': 'pending',
                'created_at': datetime.utcnow(),
                'vulnerability_count': 0,
                'error_message': None
            }
        
        scan_status_memory[scan_id]['status'] = status
        if error_message:
            scan_status_memory[scan_id]['error_message'] = error_message
        if status == 'completed':
            scan_status_memory[scan_id]['completed_at'] = datetime.utcnow()
            scan_status_memory[scan_id]['vulnerability_count'] = vuln_count

def get_scan_info(scan_id: str) -> Dict:
    """Get scan information - from DB if enabled, memory if not"""
    if USE_DATABASE:
        # scan = ScanResult.query.get(scan_id)
        # return scan if scan else None
        return None  # Placeholder until DB is enabled
    else:
        return scan_status_memory.get(scan_id)

def create_scan_record(scan_id: str, filename: str, original_filename: str):
    """Create scan record - in DB if enabled, memory if not"""
    if USE_DATABASE:
        # scan_result = ScanResult(
        #     id=scan_id,
        #     user_id=current_user.id if current_user.is_authenticated else None,
        #     filename=filename,
        #     original_filename=original_filename,
        #     status='pending'
        # )
        # db.session.add(scan_result)
        # db.session.commit()
        pass  # Placeholder until DB is enabled
    else:
        scan_status_memory[scan_id] = {
            'id': scan_id,
            'filename': filename,
            'original_filename': original_filename,
            'status': 'pending',
            'created_at': datetime.utcnow(),
            'vulnerability_count': 0,
            'error_message': None
        }
# Celery task - Enhanced async processing
@celery.task(bind=True)
def scan_file_async(self, filepath: str, report_path: str, file_id: str, user_id: Optional[int] = None):
    """Asynchronous file scanning - enhanced version of original logic"""
    try:
        # Update status to scanning
        update_scan_status(file_id, 'scanning')

        logger.info(f"Starting scan for file {file_id}")

        # Enhanced Docker command with security options
        docker_cmd = [
            "docker", "run", "--rm",
            "--security-opt", "no-new-privileges",
            "--read-only",
            "--tmpfs", "/tmp",
            "-v", f"{os.path.abspath(os.path.dirname(filepath))}:/src:ro",
            "-v", f"{os.path.abspath(report_path)}:/report",
            DOCKER_IMAGE,
            "--scan", f"/src/{os.path.basename(filepath)}",
            "--out", "/report",
            "--format", "JSON"
        ]

        # Run scan with timeout
        result = subprocess.run(
            docker_cmd, 
            check=True, 
            capture_output=True, 
            text=True, 
            timeout=SCAN_TIMEOUT
        )

        # Process results (keeping original logic structure)
        report_file = os.path.join(report_path, "dependency-check-report.json")
        if os.path.exists(report_file):
            with open(report_file, 'r') as f:
                data = json.load(f)
            
            # Count vulnerabilities
            total_vulns = 0
            for dependency in data.get('dependencies', []):
                total_vulns += len(dependency.get('vulnerabilities', []))

            # Update scan result
            update_scan_status(file_id, 'completed', vuln_count=total_vulns)

        logger.info(f"Scan completed for {file_id}")
        return {"status": "completed", "vulnerabilities": total_vulns}

    except subprocess.TimeoutExpired:
        logger.error(f"Scan timeout for {file_id}")
        update_scan_status(file_id, 'failed', 'Scan timeout')
        raise Exception("Scan timeout")

    except subprocess.CalledProcessError as e:
        logger.error(f"Docker command failed for {file_id}: {e.stderr}")
        update_scan_status(file_id, 'failed', f"Docker command failed: {e.stderr}")
        raise Exception(f"Docker command failed: {e.stderr}")

    except Exception as e:
        logger.error(f"Scan failed for {file_id}: {str(e)}")
        update_scan_status(file_id, 'failed', str(e))
        raise

# Authentication routes - OPTIONAL (uncomment to enable)
if USE_DATABASE:
    """
    # Uncomment these routes to enable authentication
    
    @app.route('/register', methods=['GET', 'POST'])
    def register():
        if request.method == 'POST':
            username = request.form['username']
            email = request.form['email']
            password = request.form['password']

            if User.query.filter_by(username=username).first():
                flash('Username already exists')
                return render_template('register.html')
            
            if User.query.filter_by(email=email).first():
                flash('Email already exists')
                return render_template('register.html')

            user = User(username=username, email=email)
            user.set_password(password)
            db.session.add(user)
            db.session.commit()

            flash('Registration successful')
            return redirect(url_for('login'))

        return render_template('register.html')

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if request.method == 'POST':
            username = request.form['username']
            password = request.form['password']
            user = User.query.filter_by(username=username).first()

            if user and user.check_password(password):
                login_user(user)
                return redirect(url_for('upload_file'))
            else:
                flash('Invalid username or password')

        return render_template('login.html')

    @app.route('/logout')
    @login_required
    def logout():
        logout_user()
        return redirect(url_for('login'))
    """
    pass

# Main route - Enhanced version of original
@app.route('/', methods=['GET', 'POST'])
def upload_file():
    """Enhanced version of original upload_file function"""
    if request.method == 'POST':
        # Original validation logic enhanced
        if 'file' not in request.files:
            flash('No file selected') if USE_DATABASE else None
            return redirect(request.url) if USE_DATABASE else ("No file selected", 400)
        
        file = request.files['file']
        if file.filename == '':
            flash('No file selected') if USE_DATABASE else None
            return redirect(request.url) if USE_DATABASE else ("No file selected", 400)

        # Enhanced validation
        try:
            if not allowed_file(file.filename):
                flash('File type not allowed') if USE_DATABASE else None
                return redirect(request.url) if USE_DATABASE else ("File type not allowed", 400)
            
            if not validate_file_size(file):
                flash('File too large (max 50MB)') if USE_DATABASE else None
                return redirect(request.url) if USE_DATABASE else ("File too large", 400)

            # Original logic enhanced with database tracking
            file_id = str(uuid4())
            original_filename = file.filename
            
            try:
                sanitized_filename = sanitize_filename(file.filename)
            except ValueError:
                sanitized_filename = f"file_{file_id}{Path(file.filename).suffix}"
            
            filename = f"{file_id}_{sanitized_filename}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            file.save(filepath)

            # Create unique output folder (original logic)
            report_path = os.path.join(REPORT_FOLDER, file_id)
            os.makedirs(report_path, exist_ok=True)

            # Enhanced: Create scan record (DB or memory)
            create_scan_record(file_id, filename, original_filename)

            # Enhanced: Async scan instead of blocking
            scan_file_async.delay(filepath, report_path, file_id, get_current_user().id if get_current_user() else None)

            if USE_DATABASE:
                flash('File uploaded successfully. Scan started.')
                return redirect(url_for('scan_status', file_id=file_id))
            else:
                return redirect(url_for('show_report', file_id=file_id))

        except Exception as e:
            logger.error(f"Upload error: {str(e)}")
            if USE_DATABASE:
                flash('Upload failed. Please try again.')
                return redirect(request.url)
            else:
                return f"Upload failed: {str(e)}", 500

    # Enhanced: Show recent scans for authenticated users (when DB enabled)
    recent_scans = []
    if USE_DATABASE and is_authenticated():
        # recent_scans = ScanResult.query.filter_by(user_id=current_user.id)\
        #                               .order_by(ScanResult.created_at.desc())\
        #                               .limit(5).all()
        pass  # Placeholder until DB is enabled
    
    return render_template('upload.html', recent_scans=recent_scans)

# New route - Scan status tracking
@app.route('/scan/<file_id>/status')
def scan_status(file_id):
    """New route for tracking scan progress"""
    # Check authorization for authenticated users
    if USE_DATABASE and is_authenticated() and not user_owns_scan(get_current_user().id, file_id):
        flash('Unauthorized access')
        return redirect(url_for('upload_file'))

    scan = get_scan_info(file_id)
    if not scan:
        return "Scan not found", 404
    
    return render_template('scan_status.html', scan=scan)

@app.route('/report/<file_id>')
def show_report(file_id):
    """Enhanced version of original show_report function"""
    # Authorization check for authenticated users
    if USE_DATABASE and is_authenticated() and not user_owns_scan(get_current_user().id, file_id):
        flash('Unauthorized access')
        return redirect(url_for('upload_file'))

    # Check if scan exists and is completed
    scan = get_scan_info(file_id)
    if scan and scan.get('status') != 'completed':
        if USE_DATABASE:
            return redirect(url_for('scan_status', file_id=file_id))
        else:
            return "Scan not completed yet", 202

    # Original report logic enhanced
    report_file = os.path.join(REPORT_FOLDER, file_id, "dependency-check-report.json")
    if not os.path.exists(report_file):
        return "Report not found", 404

    try:
        with open(report_file) as f:
            data = json.load(f)

        # Original vulnerability processing logic
        vulnerabilities = []
        for dependency in data.get('dependencies', []):
            for vuln in dependency.get('vulnerabilities', []):
                vulnerabilities.append({
                    'package': dependency.get('fileName'),
                    'name': vuln.get('name'),
                    'severity': vuln.get('severity'),
                    'description': vuln.get('description'),
                    'cwe': vuln.get('cwe'),
                    'cvssScore': vuln.get('cvssScore'),
                    'references': vuln.get('references', [])  # Enhanced
                })

        # Enhanced: Add filtering
        severity_filter = request.args.get('severity')
        if severity_filter:
            vulnerabilities = [v for v in vulnerabilities if v['severity'] == severity_filter.upper()]

        # Enhanced: Add sorting
        severity_order = {'CRITICAL': 4, 'HIGH': 3, 'MEDIUM': 2, 'LOW': 1}
        vulnerabilities.sort(
            key=lambda x: (severity_order.get(x['severity'], 0), x.get('cvssScore', 0)),
            reverse=True
        )

        # Enhanced: Add statistics
        stats = {
            'total': len(vulnerabilities) if not severity_filter else scan.vulnerability_count if scan else len(vulnerabilities),
            'critical': len([v for v in vulnerabilities if v['severity'] == 'CRITICAL']),
            'high': len([v for v in vulnerabilities if v['severity'] == 'HIGH']),
            'medium': len([v for v in vulnerabilities if v['severity'] == 'MEDIUM']),
            'low': len([v for v in vulnerabilities if v['severity'] == 'LOW'])
        }

        return render_template('dashboard.html', 
                             scan=scan,
                             vulns=vulnerabilities,  # Keep original variable name
                             stats=stats,
                             severity_filter=severity_filter)

    except Exception as e:
        logger.error(f"Error reading report {file_id}: {str(e)}")
        return "Error reading report", 500

# API endpoints - Enhancement
@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API version of file upload"""
    if 'file' not in request.files:
        return jsonify({"error": "No file provided"}), 400
    
    file = request.files['file']
    if not allowed_file(file.filename):
        return jsonify({"error": "File type not allowed"}), 400
    
    if not validate_file_size(file):
        return jsonify({"error": "File too large"}), 400

    try:
        file_id = str(uuid4())
        filename = f"{file_id}_{sanitize_filename(file.filename)}"
        filepath = os.path.join(UPLOAD_FOLDER, filename)
        file.save(filepath)

        report_path = os.path.join(REPORT_FOLDER, file_id)
        os.makedirs(report_path, exist_ok=True)

        create_scan_record(file_id, filename, file.filename)
        scan_file_async.delay(filepath, report_path, file_id)

        return jsonify({
            "scan_id": file_id,
            "status": "queued",
            "message": "Scan started successfully"
        }), 202

    except Exception as e:
        logger.error(f"API scan error: {str(e)}")
        return jsonify({"error": "Scan failed"}), 500

@app.route('/api/scan/<file_id>/status')
def api_scan_status(file_id):
    """API endpoint to check scan status"""
    scan = get_scan_info(file_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    
    return jsonify({
        "scan_id": file_id,
        "status": scan.get('status', 'unknown'),
        "created_at": scan.get('created_at').isoformat() if scan.get('created_at') else None,
        "completed_at": scan.get('completed_at').isoformat() if scan.get('completed_at') else None,
        "vulnerability_count": scan.get('vulnerability_count', 0),
        "error_message": scan.get('error_message')
    })

# Error handlers - Enhancement
@app.errorhandler(404)
def not_found_error(error):
    if USE_DATABASE:
        return render_template('error.html', error="Page not found"), 404
    else:
        return "Not found", 404

@app.errorhandler(500)
def internal_error(error):
    if USE_DATABASE:
        # db.session.rollback()  # Uncomment when DB is enabled
        pass
    logger.error(f"Internal error: {str(error)}")
    if USE_DATABASE:
        return render_template('error.html', error="Internal server error"), 500
    else:
        return "Internal error", 500

# Cleanup function - Enhancement
def cleanup_old_files():
    """Clean up old files and reports"""
    try:
        cutoff_time = datetime.utcnow() - timedelta(days=7)
        
        if USE_DATABASE:
            # old_scans = ScanResult.query.filter(ScanResult.created_at < cutoff_time).all()
            # Database cleanup logic here
            pass
        else:
            # Memory cleanup
            old_scan_ids = []
            for scan_id, scan_data in scan_status_memory.items():
                if scan_data.get('created_at', datetime.utcnow()) < cutoff_time:
                    old_scan_ids.append(scan_id)
            
            for scan_id in old_scan_ids:
                # Remove files
                scan_data = scan_status_memory[scan_id]
                try:
                    file_path = os.path.join(UPLOAD_FOLDER, scan_data.get('filename', ''))
                    if os.path.exists(file_path):
                        os.remove(file_path)
                    
                    report_dir = os.path.join(REPORT_FOLDER, scan_id)
                    if os.path.exists(report_dir):
                        import shutil
                        shutil.rmtree(report_dir)
                    
                    # Remove from memory
                    del scan_status_memory[scan_id]
                except Exception as e:
                    logger.error(f"Error cleaning up scan {scan_id}: {str(e)}")
            
            logger.info(f"Cleaned up {len(old_scan_ids)} old scans")
            
    except Exception as e:
        logger.error(f"Cleanup error: {str(e)}")

# Initialize app - Enhanced
def init_app():
    """Initialize application with database and default data"""
    if USE_DATABASE:
        # Uncomment to enable database initialization
        # with app.app_context():
        #     db.create_all()
        #     
        #     # Create default admin user if not exists
        #     if not User.query.filter_by(username='admin').first():
        #         admin = User(username='admin', email='admin@example.com')
        #         admin.set_password('admin123')  # Change this!
        #         db.session.add(admin)
        #         db.session.commit()
        #         logger.info("Created default admin user (username: admin, password: admin123)")
        pass

    # Setup cleanup scheduler
    scheduler = BackgroundScheduler()
    scheduler.add_job(cleanup_old_files, 'interval', hours=24)
    scheduler.start()
    
    # Shutdown scheduler on exit
    atexit.register(lambda: scheduler.shutdown())

# Keep original main execution
if __name__ == '__main__':
    init_app()
    app.run(debug=os.environ.get('FLASK_DEBUG', 'False').lower() == 'true', 
            host='0.0.0.0', port=int(os.environ.get('PORT', 5000)))