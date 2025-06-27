from flask import Blueprint, request, jsonify
from auth_utils import jwt_required
import sys
sys.path.append('/home/devsecops/Website/tanjiro/isosuke')
from services.file_selection import download_github_repo,save_zip
from services.yaml_generation import yaml_main
from services.sast import  analyze_files


pipeline_bp = Blueprint('pipeline', __name__, url_prefix='/api')

@pipeline_bp.route('/analysis/threat-modling/by-repoURL', methods=['POST'])
@jwt_required
def analyze_repo_by_url_threat():
    data = request.json
    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    if not repo_URL and not actor_id:
        return jsonify({"error": "Missing repo_URL or actor_id"}), 400
    try:
        data = download_github_repo(repo_URL, actor_id=actor_id)
        print("data returned : ",data)
        # result= yaml_main(data['codebase_path'], actor_id=actor_id)


        result= yaml_main(data['selected_files'],data['codebase_path'],actor_id,data['info_id'])


        
        return jsonify({"message": "Pipeline executed", "result": result}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
@pipeline_bp.route('/analysis/threat-modling/by-repoZip', methods=['POST'])
@jwt_required
def analyze_repo_by_zip_threat():
    if 'repoZip' not in request.files:
        return jsonify({"error": "Missing repoZip file"}), 400

    try:
        # Get the uploaded ZIP file
        zip_file = request.files['repoZip']
        zip_file_content = zip_file.read()
        actor_id = request.form.get('actor_id')

        # Save and extract the ZIP file
        data = save_zip(zip_file_content,actor_id=actor_id)
        extracted_folder= yaml_main(data['selected_files'],data['codebase_path'],actor_id,data['info_id'])

        return jsonify({"message": "Pipeline executed successfully", "extracted_folder": extracted_folder}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
@pipeline_bp.route('/analysis/sast/by-repoURL', methods=['POST'])
@jwt_required
def analyze_repo_by_url_sast():
    data = request.json
    repo_URL = data.get('repo_URL')
    actor_id = data.get('actor_id')
    if not repo_URL and not actor_id:
        return jsonify({"error": "Missing repo_URL or actor_id"}), 400
    try:
        data = download_github_repo(repo_URL, actor_id=actor_id)
        print("data returned : ",data)
        
        # call sast
        analyze_files(data['selected_files'],data['codebase_path'],actor_id,data['info_id'])
        
        return jsonify({"message": "Pipeline executed", "result": result}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500
    
@pipeline_bp.route('/analysis/sast/by-repoZip', methods=['POST'])
@jwt_required
def analyze_repo_by_zip_sast():
    if 'repoZip' not in request.files:
        return jsonify({"error": "Missing repoZip file"}), 400

    try:
        # Get the uploaded ZIP file
        zip_file = request.files['repoZip']
        zip_file_content = zip_file.read()
        actor_id = request.form.get('actor_id')

        # Save and extract the ZIP file
        extracted_folder = save_zip(zip_file_content,actor_id=actor_id)

        #
        # call sast
        

        return jsonify({"message": "Pipeline executed successfully", "extracted_folder": extracted_folder}), 200
    except Exception as e:
        return jsonify({"error": str(e)}), 500