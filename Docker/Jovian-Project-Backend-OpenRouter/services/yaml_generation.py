import os
import requests
from pathlib import Path
from yamlgeneration.structure_generator import generate_file_structure
from yamlgeneration.file_selector import select_relevant_files
from yamlgeneration.content_processor import process_file_contents
from yamlgeneration.yaml_generator import generate_yaml
from yamlgeneration.yaml_validator import validate_and_save_yaml
from services import threat_modling
from openai import OpenAI
from mongomodels import Info, InfoStatusEnum, InfoScan, Actor
import uuid
from datetime import timedelta, timezone, datetime
from utils.config import Config


IST = timezone(timedelta(hours=5, minutes=30))


def update_info_status(info_id: str, status: InfoStatusEnum) -> None:
    """Update the status of Info document in MongoDB."""
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = status
            info.save()
            Config.logger.info(f"Updated Info {info_id} status to '{status}'")
    except Exception as e:
        Config.logger.error(f"Failed to update Info status to '{status}': {str(e)}")


def yaml_main(selected_files, codebase_path, actor_id=None, info_scan_id=None):
    """Main function to run the YAML generator pipeline."""
    api_key = os.environ.get("OPENROUTER_API_KEY")
    
    if not api_key:
        Config.logger.error("OPENROUTER_API_KEY not set in environment variables")
        raise ValueError("OPENROUTER_API_KEY not set in environment variables")

    codebase_path = Path(codebase_path)
    if not codebase_path.is_dir():
        Config.logger.error(f"Invalid codebase path: {codebase_path}")
        raise ValueError(f"Invalid codebase path: {codebase_path}")

    # --- Create Info entry here ---
    info_id = str(uuid.uuid4())
    project_name = codebase_path.name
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
        status=InfoStatusEnum.NOT_STARTED
    )
    info.save()
    Config.logger.info(f"Created Info entry with status 'Not_Started': {info.to_json()}")


    # --- Immediately update InfoScan.tm_info_id ---
    if info_scan_id:
        info_scan = InfoScan.objects(id=info_scan_id).first()
        if info_scan:
            info_scan.tm_info_id = info
            info_scan.save()
            Config.logger.info(f"Updated InfoScan {info_scan_id} tm_info_id with Info {info_id}")
        
    if not info_id:
        update_info_status(info_id, InfoStatusEnum.FAILED)
        return

    update_info_status(info_id, InfoStatusEnum.IN_PROGRESS)

    # Initialize OpenAI client with OpenRouter API
    client = OpenAI(
        base_url="https://openrouter.ai/api/v1",
        api_key=api_key,
    )
    Config.logger.info("Initialized OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    try:
   
        # Step 3: Process file contents
        Config.logger.info("Processing file contents")
        summaries = process_file_contents(client, selected_files, codebase_path)
        if not summaries:
            Config.logger.warning("No summaries generated")
            return

        # Step 4: Generate YAML
        Config.logger.info("Generating YAML")
        yaml_content = generate_yaml(client, summaries)

        # Step 5: Validate and save YAML
        Config.logger.info("Validating and saving YAML")
        validate_and_save_yaml(client, yaml_content)

        base_dir = Path(os.path.abspath(__file__)).parent.parent
        yaml_content = os.path.join(base_dir, "output", "architecture.yaml")

        threat_modling.main(yaml_content, info_id=info_id, actor_id=actor_id)
    except requests.RequestException as e:
        Config.logger.error(f"Request failed: {str(e)}")
        _set_info_status_failed(str(info_id))
        raise
    except Exception as e:
        Config.logger.error(f"Pipeline failed: {str(e)}")
        _set_info_status_failed(str(info_id))
        raise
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

def _set_info_status_failed(info_id):
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = InfoStatusEnum.FAILED  # Use Enum
            info.save()
            Config.logger.info(f"Set Info {info_id} status to 'Failed'")
    except Exception as e:
        Config.logger.error(f"Failed to set Info status to 'Failed': {str(e)}")


