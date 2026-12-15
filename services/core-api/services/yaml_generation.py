import os
import shutil
import requests
from pathlib import Path
from engines.yaml_generation.structure_generator import generate_file_structure
from engines.yaml_generation.file_selector import select_relevant_files
from engines.yaml_generation.content_processor import process_file_contents
from engines.yaml_generation.yaml_generator import generate_yaml
from engines.yaml_generation.yaml_validator import validate_and_save_yaml
from services import threat_modeling
from services.model_lock import tm_pipeline_lock
from openai import OpenAI
from models import Info, InfoStatusEnum, InfoScan, Actor
import uuid
from datetime import timedelta, timezone, datetime
from utils.config import Config

BASE_DIR = Path(os.path.abspath(__file__)).parent.parent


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


def yaml_main(selected_files, codebase_path, actor_id=None, info_scan_id=None, repo_URL=None, repo_name=None):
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
    now_ist = datetime.now(IST)
    info = Info(
        id=info_id,
        name=repo_name if repo_name else project_name,
        repo_name=repo_URL if repo_URL else project_name,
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

    with tm_pipeline_lock:
        try:
            _run_tm_pipeline(client, selected_files, codebase_path, info_id, actor_id)
        except requests.RequestException as e:
            Config.logger.error(f"Request failed: {str(e)}")
            _set_info_status_failed(str(info_id))
            raise
        except Exception as e:
            Config.logger.error(f"Pipeline failed: {str(e)}")
            _set_info_status_failed(str(info_id))
            raise
        finally:
            _clean_shared_outputs()


def _run_tm_pipeline(client, selected_files, codebase_path, info_id, actor_id):
    # Step 3: Process file contents
    Config.logger.info("Processing file contents")
    summaries = process_file_contents(client, selected_files, codebase_path)
    if not summaries:
        Config.logger.warning("No summaries generated")
        _set_info_status_failed(str(info_id))
        return

    # Step 4: Generate YAML
    Config.logger.info("Generating YAML")
    yaml_content = generate_yaml(client, summaries)

    # Step 5: Validate and save YAML
    Config.logger.info("Validating and saving YAML")
    validate_and_save_yaml(client, yaml_content)

    yaml_path = os.path.join(BASE_DIR, "output", "architecture.yaml")
    threat_modeling.main(yaml_path, info_id=info_id, actor_id=actor_id)


def _clean_shared_outputs():
    """Remove intermediate files; results are already stored in MongoDB."""
    for folder in (os.path.join(BASE_DIR, "output"), os.path.join(BASE_DIR, Config.HTML_OUTPUT_DIR)):
        shutil.rmtree(folder, ignore_errors=True)


def _set_info_status_failed(info_id):
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = InfoStatusEnum.FAILED  # Use Enum
            info.save()
            Config.logger.info(f"Set Info {info_id} status to 'Failed'")
    except Exception as e:
        Config.logger.error(f"Failed to set Info status to 'Failed': {str(e)}")


