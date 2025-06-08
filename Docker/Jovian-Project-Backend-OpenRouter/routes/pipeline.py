from flask import Blueprint, request, jsonify
from auth_utils import jwt_required
import sys
sys.path.append('/home/devsecops/Website/tanjiro/isosuke')
from services.yaml_generation import download_github_repo,save_zip


pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

@pipeline_bp.route('/Analysis/by-repoURL', methods=['POST'])
@jwt_required
def run_pipeline_api():
    data = request.json
    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    if not repo_URL and not actor_id:
        return jsonify({"error": "Missing repo_URL or actor_id"}), 400
    try:
        result = download_github_repo(repo_URL, actor_id=actor_id)
        return jsonify({"message": "Pipeline executed", "result": result}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
@pipeline_bp.route('/Analysis/by-repoZip', methods=['POST'])
@jwt_required
def analyze_repo_by_zip():
    if 'repoZip' not in request.files:
        return jsonify({"error": "Missing repoZip file"}), 400

    try:
        # Get the uploaded ZIP file
        zip_file = request.files['repoZip']
        zip_file_content = zip_file.read()
        actor_id = request.form.get('actor_id')

        # Save and extract the ZIP file
        extracted_folder = save_zip(zip_file_content,actor_id=actor_id)

        return jsonify({"message": "Pipeline executed successfully", "extracted_folder": extracted_folder}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500