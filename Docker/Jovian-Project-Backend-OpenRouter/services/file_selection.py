import os
import shutil
from typing import Tuple, Union
import requests
import zipfile
from pathlib import Path
# MODIFIED: Added imports for URL parsing
from urllib.parse import urlparse, quote_plus
from yamlgeneration.structure_generator import generate_file_structure
from yamlgeneration.file_selector import select_relevant_files
from openai import OpenAI
from mongomodels import Info, InfoStatusEnum
import uuid
from datetime import datetime, timedelta, timezone
from utils.config import Config
import json

IST = timezone(timedelta(hours=5, minutes=30))

# MODIFIED: Replaced 'download_github_repo' with the more versatile 'download_git_repo'
def download_git_repo(repo_URL: str, access_token: str = None, actor_id: str = None):
    """
    Download a Git repo as a zip from GitHub or GitLab, then extract it.
    Supports public and private repositories (if access_token is provided).
    Tries 'main' first, then 'master' branch.
    """
    try:
        parsed_url = urlparse(repo_URL)
        hostname = parsed_url.hostname
        # Cleanly get owner/repo from path, removing a potential '.git' suffix
        path_parts = parsed_url.path.removesuffix('.git').strip('/').split('/')
        if len(path_parts) < 2:
            raise ValueError("URL path must contain an owner and repository name (e.g., 'owner/repo').")
        owner = path_parts[0]
        repo = path_parts[1]
    except Exception as e:
        Config.logger.error(f"Failed to parse repository URL '{repo_URL}': {e}")
        raise ValueError(f"Invalid repository URL: {repo_URL}")

    headers = {}
    provider = ""
    api_url_template = ""

    # Logic to handle GitHub URLs
    if hostname == 'github.com':
        provider = "GitHub"
        if access_token:
            headers['Authorization'] = f'token {access_token}'
        api_url_template = f"https://api.github.com/repos/{owner}/{repo}/zipball/{{branch}}"

    # Logic to handle GitLab URLs
    elif hostname == 'gitlab.com':
        provider = "GitLab"
        if access_token:
            headers['PRIVATE-TOKEN'] = access_token
        # GitLab's API uses a URL-encoded project path (e.g., 'owner%2Freponame')
        project_path = quote_plus(f"{owner}/{repo}")
        api_url_template = f"https://{hostname}/api/v4/projects/{project_path}/repository/archive.zip?sha={{branch}}"
    
    else:
        Config.logger.error(f"Unsupported Git provider: {hostname}")
        raise ValueError(f"Unsupported Git provider. Only github.com and gitlab.com are supported.")

    # Attempt to download from 'main' and then 'master' branch
    for branch in ["main", "master"]:
        url = api_url_template.format(branch=branch)
        try:
            # Use stream=True for efficient download of large repository files
            response = requests.get(url, headers=headers, stream=True, timeout=300)
            response.raise_for_status()  # This will raise an exception for 4xx/5xx errors

            zip_path = Path("downloaded_repo.zip")
            with open(zip_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    f.write(chunk)
            
            Config.logger.info(f"Successfully downloaded repo zip from {provider} (branch: {branch})")
            return extract_zip(zip_path, actor_id)

        except requests.exceptions.HTTPError as e:
            Config.logger.warning(f"Failed to download from {provider} (branch: '{branch}'): Status {e.response.status_code}. Trying next option.")
        except requests.exceptions.RequestException as e:
            Config.logger.warning(f"Request failed for {provider} (branch: '{branch}'): {e}. Trying next option.")

    Config.logger.error(f"Failed to download repo from {repo_URL} from all attempted branches.")
    raise ConnectionError(f"Could not download repository from {repo_URL}. Check URL, branch names ('main' or 'master'), permissions, and access token.")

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

    if extract_dir.exists() and extract_dir.is_dir():
        shutil.rmtree(extract_dir)

    extract_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(zip_path, 'r') as zip_ref:
        zip_ref.extractall(extract_dir)
    Config.logger.info(f"Extracted zip to {extract_dir}")

    try:
        os.remove(zip_path)
        Config.logger.info(f"Deleted zip file: {zip_path}")
    except Exception as e:
        Config.logger.error(f"Failed to delete zip file {zip_path}: {e}")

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

    client = OpenAI(
        base_url="https://openrouter.ai/api/v1",
        api_key=api_key,
    )
    Config.logger.info("Initialized OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    try:
        Config.logger.info("Generating file structure")
        file_paths = generate_file_structure(codebase_path)

        Config.logger.info("Selecting relevant files")
        selected_files = select_relevant_files(client, file_paths, codebase_path)
        if not selected_files:
            Config.logger.warning("No relevant files selected")
            return
        
        return {"selected_files": selected_files, "codebase_path": codebase_path, "actor_id": actor_id}

    except requests.RequestException as e:
        Config.logger.error(f"Request failed: {str(e)}")
        raise
    except Exception as e:
        Config.logger.error(f"Pipeline failed: {str(e)}")
        raise

def _set_info_status_failed(info_id):
    try:
        info = Info.objects(id=str(info_id)).first()
        if info:
            info.status = InfoStatusEnum.FAILED
            info.save()
            Config.logger.info(f"Set Info {info_id} status to 'Failed'")
    except Exception as e:
        Config.logger.error(f"Failed to set Info status to 'Failed': {str(e)}")