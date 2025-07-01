from http.client import HTTPException
import os
from pathlib import Path
import traceback
from typing import List
from SAST.code_analyzer import CodeAnalyzer
from config import Config
from SAST.sast_models import VulnerabilityReport2


# mongodb : 
from pymongo import MongoClient
import json



    # analyze_files(data['selected_files'],data['codebase_path'],actor_id,data['info_id'])
def analyze_files(selected_files: List[str], codebase_path: List[str],  actor_id: str, info_id: str) :
    """
    Analyze multiple files for security vulnerabilities.

    Args:
        file_paths (List[str]): List of file paths (filenames only) to analyze.

    Returns:
        dict: The combined vulnerability report for all files.
    """
   
    combined_report = {"files": []}
    try:
        analyzer = CodeAnalyzer()
        for file_path in selected_files:
            try:
                full_path = codebase_path / file_path
                with open(full_path, "r", encoding="utf-8") as f:
                    content = f.read()
                report = analyzer.analyze_code(content, file_path)
                if hasattr(report, "model_dump"):
                    combined_report["files"].append({
                        "filename": file_path,
                        "report": report.model_dump()
                    })
                    
                
            except Exception as file_exc:
                Config.logger.error(f"Error reading or analyzing {file_path}: {str(file_exc)}")
                combined_report["files"].append({
                    "filename": file_path,
                    "error": str(file_exc)
                })
       
        
    except Exception as e:
        Config.logger.error(f"Error in analyze_files: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        # Delete folder extracted_repo
        import shutil
        base_dir = Path(os.path.abspath(__file__)).parent.parent
        extracted_repo_dir = os.path.join(base_dir, "extracted_repo")
        try:
            if os.path.exists(extracted_repo_dir):
                shutil.rmtree(extracted_repo_dir)
                Config.logger.info(f"Deleted directory: {extracted_repo_dir}")
            else:
                Config.logger.info(f"Directory does not exist: {extracted_repo_dir}")
        except Exception as e:
            Config.logger.error(f"Failed to delete directory {extracted_repo_dir}: {e}")
    
    
     # Save the combined report to MongoDB
    try: 
        document : VulnerabilityReport2 = {
            "infoId": str(info_id),
            "actorId": str(actor_id),  
            "content": combined_report
        }
        
        # Connect to MongoDB (adjust URI as needed)
        client = MongoClient("mongodb://localhost:27017/")
        db = client["temp1"]
        collection = db["vulnerability_reports2"]
        result = collection.insert_one(document)
        print("Inserted document ID:", result.inserted_id)
        
    except Exception as e:
        Config.logger.error(f"Error in storing the FIle in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))

    
    


