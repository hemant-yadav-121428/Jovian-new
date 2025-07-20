import os
from typing import Tuple, Union
import requests
import zipfile
from pathlib import Path
from yamlgeneration.structure_generator import generate_file_structure
from yamlgeneration.file_selector import select_relevant_files
from openai import OpenAI
from mongomodels import InfoActor, Info  # Use MongoDB models
import uuid
from datetime import datetime, timedelta, timezone
from utils.config import Config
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
    return main(codebase_path, actor_id=actor_id)

def main(codebase_path, actor_id=None):
    """Main function to run the YAML generator pipeline."""
    api_key = os.environ.get("OPENROUTER_API_KEY")
    
    if not api_key:
        Config.logger.error("OPENROUTER_API_KEY not set in environment variables")
        raise ValueError("OPENROUTER_API_KEY not set in environment variables")

    codebase_path = Path(codebase_path)
    if not codebase_path.is_dir():
        Config.logger.error(f"Invalid codebase path: {codebase_path}")
        raise ValueError(f"Invalid codebase path: {codebase_path}")

    # --- Create Info entry before file selection ---
    info_id = str(uuid.uuid4())
    project_name = codebase_path.name
    try:
        now_utc = datetime.now(timezone.utc)
        if os.path.exists("/.dockerenv"):
            now_ist = now_utc.astimezone(IST) + timedelta(minutes=20)
        else:
            now_ist = now_utc.astimezone(IST)
        info = Info(
            id=info_id,
            name=project_name,
            repo_name=project_name,
            scan_date=now_ist,
            is_updated=False,
            is_deleted=False,
            status='Not_Started'
        )
        info.save()
        Config.logger.info(f"Created Info entry with status 'Not_Started': {info.to_json()}")

        # Save actor info if actor_id is provided
        if actor_id:
            save_actorinfo(info_id, actor_id)
            Config.logger.info(f"Saved actor info for Info ID {info_id} and Actor ID {actor_id}")

    except Exception as e:
        Config.logger.error(f"Failed to create Info entry or save actor info: {str(e)}")
        raise

    # Initialize OpenAI client with OpenRouter API
    client = OpenAI(
        base_url="https://openrouter.ai/api/v1",
        api_key=api_key,
    )
    Config.logger.info("Initialized OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    try:
        # Step 1: Generate file structure
        Config.logger.info("Generating file structure")
        file_paths = generate_file_structure(codebase_path)

        # Step 2: Select relevant files
        Config.logger.info("Selecting relevant files")
        selected_files = select_relevant_files(client, file_paths, codebase_path)
        if not selected_files:
            Config.logger.warning("No relevant files selected")
            return
        
        return {"selected_files": selected_files, "codebase_path": codebase_path, "actor_id": actor_id, "info_id": info_id}

    except requests.RequestException as e:
        Config.logger.error(f"Request failed: {str(e)}")
        _set_info_status_failed(str(info_id))
        raise
    except Exception as e:
        Config.logger.error(f"Pipeline failed: {str(e)}")
        _set_info_status_failed(str(info_id))
        raise

def _set_info_status_failed(info_id):
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = 'Failed'
            info.save()
            Config.logger.info(f"Set Info {info_id} status to 'Failed'")
    except Exception as e:
        Config.logger.error(f"Failed to set Info status to 'Failed': {str(e)}")

def save_actorinfo(info_id: str, actor_id: str) -> Union[bool, Tuple[bool, str]]:
    """
    Saves actor information to MongoDB.
    Args:
        info_id (str): The info ID.
        actor_id (str): The actor ID.
    """
    try:
        info_ref = Info.objects(id=str(info_id)).first()
        info_actor = InfoActor(
            id=str(uuid.uuid4()),
            info_id=info_ref,
            actor_id=actor_id,
            is_updated=False,
            updated_on=datetime.now(),
            comment='Please provide comment'
        )
        Config.logger.info(f"Inserting new InfoActor: {info_actor}")
        info_actor.save()
        return True
    except Exception as e:
        Config.logger.error(f"Unexpected Error saving InfoActor: {str(e)}")
        return False, f"Unexpected Error saving InfoActor: {str(e)}"