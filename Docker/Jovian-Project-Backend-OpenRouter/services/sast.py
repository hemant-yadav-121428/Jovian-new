from http.client import HTTPException
import os
from pathlib import Path
import traceback
from typing import List
from SAST.code_analyzer import CodeAnalyzer
from utils.config import Config
from SAST.sast_models import VulnerabilityReport2
from models import Info, db
from utils.mongo import save_vulnerability_report


def analyze_files(selected_files: List[str], codebase_path: List[str],  actor_id: str, info_id: str) :
    """
    Analyze multiple files for security vulnerabilities.

    Args:
        file_paths (List[str]): List of file paths (filenames only) to analyze.

    Returns:
        dict: The combined vulnerability report for all files.
    """
    if not info_id:
        _set_info_status_failed(info_id)
        return

    session = db.session
    try:
        info = session.query(Info).filter_by(id=str(info_id)).first()
        if info:
            info.status = 'inprogress'
            session.commit()
            Config.logger.info(f"Updated Info {info_id} status to 'inprogress'")
    except Exception as e:
        session.rollback()
        Config.logger.error(f"Failed to update Info status to inprogress: {str(e)}")
    finally:
        session.close()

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
        save_vulnerability_report(document)
    except Exception as e:
        Config.logger.error(f"Error in storing the FIle in Mongo: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))
    
    session = db.session
    try:
        info = session.query(Info).filter_by(id=str(info_id)).first()
        if info:
            info.status = 'completed'
            session.commit()
            Config.logger.info(f"Updated Info {info_id} status to 'completed'")
    except Exception as e:
        session.rollback()
        Config.logger.error(f"Failed to update Info status to completed: {str(e)}")
    finally:
        session.close()

def _set_info_status_failed(info_id):
    """Set Info.status to 'failed' in the database."""
    session = db.session
    try:
        info = session.query(Info).filter_by(id=str(info_id)).first()
        if info:
            info.status = 'failed'
            session.commit()
            Config.logger.info(f"Set Info {info_id} status to 'failed'")
    except Exception as e:
        session.rollback()
        Config.logger.error(f"Failed to set Info status to 'failed': {str(e)}")
    finally:
        session.close()


