import argparse
import asyncio
import logging
import os
from typing import Tuple, Union
import requests
import zipfile
from pathlib import Path
from yamlgeneration.structure_generator import generate_file_structure
from yamlgeneration.file_selector import select_relevant_files
# from yamlgeneration.content_processor import process_file_contents
# from yamlgeneration.yaml_generator import generate_yaml
# from yamlgeneration.yaml_validator import validate_and_save_yaml
# from services import threat_modling
from openai import OpenAI
# from models import InfoActor, db, Info  
import uuid
from datetime import datetime, timedelta, timezone
from config import Config
# from sqlalchemy.exc import IntegrityError, OperationalError, SQLAlchemyError
from datetime import datetime, timezone
import json


IST = timezone(timedelta(hours=5, minutes=30))



def download_github_repo(repo_URL, actor_id=None):
    """Download a GitHub repo as zip and save it, then extract. Tries 'main' first, then 'master'."""
    for branch in ["main", "master"]:
        zip_url = repo_URL.rstrip('/') + f'/archive/refs/heads/{branch}.zip'
        response = requests.get(zip_url)
        if response.status_code == 200:
            zip_path = Path("downloaded_repo.zip")
            with open(zip_path, "wb") as f:
                f.write(response.content)
            Config.logger.info(f"Downloaded repo zip to {zip_path} (branch: {branch})")
            
            return extract_zip(zip_path, actor_id)
        else:
            Config.logger.warning(f"Failed to download repo from branch '{branch}': {response.status_code}")
    Config.logger.error(f"Failed to download repo from both 'main' and 'master' branches.")

def save_zip(zip_file_content, actor_id=None):
    """Save zip content to file, then extract."""
    zip_path = Path("uploaded_repo.zip")
    with open(zip_path, "wb") as f:
        f.write(zip_file_content)
    Config.logger.info(f"Saved uploaded zip to {zip_path}")
    return extract_zip(zip_path, actor_id)

def extract_zip(zip_path, actor_id=None):
    """Extract zip and run main pipeline on extracted folder, then delete the zip."""
    extract_dir = Path("extracted_repo")
    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(extract_dir)
    Config.logger.info(f"Extracted zip to {extract_dir}")
    # Delete the zip file after extraction
    try:
        os.remove(zip_path)
        Config.logger.info(f"Deleted zip file: {zip_path}")
    except Exception as e:
        Config.logger.error(f"Failed to delete zip file {zip_path}: {e}")
    # Find the top-level directory in the zip
    extracted_dirs = [d for d in extract_dir.iterdir() if d.is_dir()]
    if extracted_dirs:
        codebase_path = extracted_dirs[0]
    else:
        codebase_path = extract_dir
    # main(codebase_path, actor_id=actor_id)
    return {"codebase_path":codebase_path, "actor_id":actor_id}

# def save_actorinfo(session, info_id: uuid.UUID, actor_id: uuid.UUID) -> Union[bool, Tuple[bool, str]]:

#     """

#     Saves actor information to the database.
 
#     Args:

#         session (Session): The SQLAlchemy session.

#         info_id (UUID): The info ID.

#         actor_id (UUID): The actor ID.

#     """

#     try:

#         info_actor = InfoActor(

#             id=uuid.uuid4(),

#             info_id=info_id,

#             actor_id=actor_id,

#             is_updated=False,

#             updated_on=datetime.now(),

#             comment='Please provide comment'

#         )

#         Config.logger.info(f"Inserting new InfoActor: {info_actor}")

#         session.add(info_actor)

#     except IntegrityError as ie:

#         session.rollback()

#         Config.logger.error(f"IntegrityError to saving InfoActor: {str(ie)}")

#         return False, f"IntegrityError to saving InfoActor: {str(ie)}"

#     except OperationalError as oe:

#         session.rollback()

#         Config.logger.error(f"Operational Error to saving InfoActor: {str(oe)}")

#         return False, f"Operational Error to saving InfoActor: {str(oe)}"

#     except SQLAlchemyError as soe:

#         session.rollback()

#         Config.logger.error(f"SQLAlchemyError saving InfoActor: {str(soe)}")

#         return False, f"SQLAlchemyError saving InfoActor: {str(soe)}"

#     except Exception as e:

#         session.rollback()

#         Config.logger.error(f"Unexpected Error saving InfoActor: {str(e)}")

#         return False, f"Unexpected Error saving InfoActor: {str(soe)}"








# def main(codebase_path, actor_id=None):
#     """Main function to run the YAML generator pipeline."""
#     api_key = os.environ.get("OPENROUTER_API_KEY")
    
#     if not api_key:
#         Config.logger.error("OPENROUTER_API_KEY not set in environment variables")
#         raise ValueError("OPENROUTER_API_KEY not set in environment variables")

#     codebase_path = Path(codebase_path)
#     if not codebase_path.is_dir():
#         Config.logger.error(f"Invalid codebase path: {codebase_path}")
#         raise ValueError(f"Invalid codebase path: {codebase_path}")

#     # --- Create Info entry before file selection ---
#     # session = db.session
#     info_id = uuid.uuid4()
#     project_name = codebase_path.name
#     try:
#         # Use UTC time and convert to IST correctly
#         now_utc = datetime.now(timezone.utc)
#         now_ist = now_utc.astimezone(IST) + timedelta(minutes=20)
#         # info = Info(
#         #     id=str(info_id),
#         #     name=project_name,
#         #     repo_name=project_name,
#         #     scan_date=now_ist,
#         #     is_updated=False,
#         #     is_deleted=False,
#         #     status='notstarted'
#         # )
#         # session.add(info)
#         # session.commit()
#         # Config.logger.info(f"Created Info entry with status 'notstarted': {info.to_dict()}")

#         # Save actor info if actor_id is provided
#         # if actor_id:
#         #     save_actorinfo(session, info_id, actor_id)
#         #     session.commit()
#         #     Config.logger.info(f"Saved actor info for Info ID {info_id} and Actor ID {actor_id}")

#     except Exception as e:
#         # session.rollback()
#         Config.logger.error(f"Failed to create Info entry or save actor info: {str(e)}")
#         raise
#     # finally:
#         # session.close()
#     # ------------------------------------------------

#     # Initialize OpenAI client with OpenRouter API
#     client = OpenAI(
#         base_url="https://openrouter.ai/api/v1",
#         api_key=api_key,
#     )
#     Config.logger.info("Initialized OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

#     try:
#         # Step 1: Generate file structure
#         Config.logger.info("Generating file structure")
#         file_paths = generate_file_structure(codebase_path)

#         # Step 2: Select relevant files
#         Config.logger.info("Selecting relevant files")
#         selected_files = select_relevant_files(client, file_paths, codebase_path)
#         if not selected_files:
#             Config.logger.warning("No relevant files selected")
#             return
        
#         #  array [ imp files ]
#         # Join codebase_path to all selected files to get absolute paths
#         important_files = [str(codebase_path / f) for f in selected_files]

#         # Call the FastAPI endpoint to analyze files
#         try:
#             api_url = "http://127.0.0.1:8000/analyze/files"
#             response = requests.post(
#                 api_url,
#                 json=important_files,  # Send as JSON array
#                 timeout=120
#             )
#             if response.status_code == 200:
#                 analysis_result = response.json()
#                 Config.logger.info(f"Analysis result: {analysis_result}")
#             else:
#                 Config.logger.error(f"API call failed: {response.status_code} - {response.text}")
        
#             # Save analysis_result as JSON in root directory
#             root_dir = Path(os.path.abspath(__file__)).parent.parent
#             output_path = root_dir / "final_result.json"
#             with open(output_path, "w", encoding="utf-8") as f:
#                 json.dump(analysis_result, f, ensure_ascii=False, indent=2)
#             Config.logger.info(f"Saved analysis result to {output_path}")
#             return analysis_result
#         except Exception as api_exc:
#             Config.logger.error(f"Exception during API call: {str(api_exc)}")
#     except requests.RequestException as e:
#         Config.logger.error(f"Request failed: {str(e)}")
#         _set_info_status_failed(str(info_id))
#         raise
#     except Exception as e:
#         Config.logger.error(f"Pipeline failed: {str(e)}")
#         _set_info_status_failed(str(info_id))
#         raise
#     finally:
#         # Delete folder extracted_repo
#         import shutil
#         base_dir = Path(os.path.abspath(__file__)).parent.parent
#         extracted_repo_dir = os.path.join(base_dir, "extracted_repo")
#         try:
#             if os.path.exists(extracted_repo_dir):
#                 shutil.rmtree(extracted_repo_dir)
#                 Config.logger.info(f"Deleted directory: {extracted_repo_dir}")
#             else:
#                 Config.logger.info(f"Directory does not exist: {extracted_repo_dir}")
#         except Exception as e:
#             Config.logger.error(f"Failed to delete directory {extracted_repo_dir}: {e}")

# def _set_info_status_failed(info_id):
#     """Set Info.status to 'failed' in the database."""
#     # session = db.session
#     try:
#         # info = session.query(Info).filter_by(id=str(info_id)).first()
#         # if info:
#         #     info.status = 'failed'
#         #     session.commit()
#             Config.logger.info(f"Set Info {info_id} status to 'failed'")
#     except Exception as e:
#         # session.rollback()
#         Config.logger.error(f"Failed to set Info status to 'failed': {str(e)}")
#     # finally:
#     #     session.close()


# if __name__ == "__main__":
#     download_github_repo("https://github.com/Anup2414/StudySphere")
