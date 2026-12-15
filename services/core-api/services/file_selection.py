import os
import shutil
import zipfile
from pathlib import Path
from typing import Dict, Optional
from urllib.parse import quote_plus, urlparse
import uuid

import requests
from openai import OpenAI

from utils.config import Config
from engines.yaml_generation.file_selector import select_relevant_files
from engines.yaml_generation.structure_generator import generate_file_structure

BASE_WORKSPACE_DIR = Path("workspaces")
BASE_WORKSPACE_DIR.mkdir(parents=True, exist_ok=True)


def download_git_repo(
    repo_URL: str,
    access_token: Optional[str] = None,
    actor_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
) -> Dict:
    """Download a GitHub/GitLab repo as a ZIP, extract it, and run the selector pipeline."""
    if not repo_URL:
        raise ValueError("Repository URL is required.")

    parsed_url = urlparse(repo_URL)
    hostname = parsed_url.hostname or ""
    path_parts = parsed_url.path.removesuffix(".git").strip("/").split("/")
    if len(path_parts) < 2:
        raise ValueError("Repository URL must include both owner and repository name.")
    owner, repo = path_parts[:2]

    headers = {}
    provider = None
    api_url_template = None

    if hostname.lower() == "github.com":
        provider = "GitHub"
        if access_token:
            headers["Authorization"] = f"token {access_token}"
        api_url_template = f"https://api.github.com/repos/{owner}/{repo}/zipball/{{branch}}"
    elif hostname.lower() == "gitlab.com":
        provider = "GitLab"
        if access_token:
            headers["PRIVATE-TOKEN"] = access_token
        project_path = quote_plus(f"{owner}/{repo}")
        api_url_template = (
            f"https://{hostname}/api/v4/projects/{project_path}/repository/archive.zip?sha={{branch}}"
        )
    else:
        raise ValueError("Unsupported Git provider. Only GitHub and GitLab are supported.")

    workspace_root = _workspace_root(workspace_id)
    zip_path = workspace_root / "repo.zip"

    for branch in ("main", "master"):
        url = api_url_template.format(branch=branch)
        try:
            response = requests.get(url, headers=headers, stream=True, timeout=300)
            response.raise_for_status()
            downloaded = 0
            with open(zip_path, "wb") as f:
                for chunk in response.iter_content(chunk_size=8192):
                    if chunk:
                        downloaded += len(chunk)
                        if downloaded > Config.MAX_UPLOAD_BYTES:
                            raise ValueError(
                                f"Repository archive exceeds {Config.MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit."
                            )
                        f.write(chunk)
            Config.logger.info(
                f"Downloaded {repo_URL} ({provider}) branch '{branch}' into {zip_path}"
            )
            return extract_zip(
                zip_path,
                actor_id=actor_id,
                workspace_id=workspace_id,
                repo_name_override=f"{owner}-{repo}",
            )
        except requests.HTTPError as exc:
            status = exc.response.status_code if exc.response is not None else "unknown"
            Config.logger.warning(
                f"Failed to download {repo_URL} ({provider}) branch '{branch}' [status={status}]"
            )
        except requests.RequestException as exc:
            Config.logger.warning(
                f"Request error downloading {repo_URL} ({provider}) branch '{branch}': {exc}"
            )

    raise ValueError(
        f"Could not download repository {repo_URL}. Check URL, credentials, and branch names."
    )


def save_zip(
    zip_file_content: bytes,
    actor_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    source_name: str = "uploaded-archive",
) -> Dict:
    """Persist an uploaded ZIP to the workspace, extract, and run the selector pipeline."""
    if not zip_file_content:
        raise ValueError("Empty ZIP upload is not allowed.")

    workspace_root = _workspace_root(workspace_id)
    zip_path = workspace_root / "upload.zip"
    with open(zip_path, "wb") as fh:
        fh.write(zip_file_content)
    Config.logger.info(f"Saved uploaded ZIP to {zip_path}")

    return extract_zip(
        zip_path,
        actor_id=actor_id,
        workspace_id=workspace_id,
        repo_name_override=source_name,
    )


def _check_zip_limits(zip_ref: zipfile.ZipFile) -> None:
    """Reject archives that would expand beyond configured limits (zip bombs)."""
    entries = zip_ref.infolist()
    if len(entries) > Config.MAX_ZIP_ENTRIES:
        raise ValueError(f"Archive has too many files (limit {Config.MAX_ZIP_ENTRIES}).")
    total = sum(e.file_size for e in entries)
    if total > Config.MAX_EXTRACTED_BYTES:
        raise ValueError(
            f"Archive expands beyond {Config.MAX_EXTRACTED_BYTES // (1024 * 1024)} MB limit."
        )


def extract_zip(
    zip_path: Path,
    actor_id: Optional[str] = None,
    workspace_id: Optional[str] = None,
    repo_name_override: Optional[str] = None,
) -> Dict:
    """Extract a ZIP file into the workspace, run selectors, and return metadata."""
    workspace_root = _workspace_root(workspace_id)
    extract_dir = workspace_root / "extracted_repo"

    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)

    try:
        with zipfile.ZipFile(zip_path, "r") as zip_ref:
            _check_zip_limits(zip_ref)
            zip_ref.extractall(extract_dir)
    except zipfile.BadZipFile:
        raise ValueError("Uploaded file is not a valid ZIP archive.")
    Config.logger.info(f"Extracted {zip_path} into {extract_dir}")

    if zip_path.exists():
        zip_path.unlink()

    codebase_path = _detect_codebase_root(extract_dir)
    repo_name = repo_name_override or codebase_path.name

    return main(codebase_path, actor_id=actor_id, repo_name=repo_name)


def main(codebase_path: Path, actor_id: Optional[str] = None, repo_name: Optional[str] = None) -> Dict:
    """Run the YAML generation pipeline for the extracted repository."""
    api_key = os.environ.get("OPENROUTER_API_KEY")
    if not api_key:
        raise ValueError("OPENROUTER_API_KEY not set in environment variables")

    codebase_path = Path(codebase_path)
    if not codebase_path.is_dir():
        raise ValueError(f"Invalid codebase path: {codebase_path}")

    client = OpenAI(base_url="https://openrouter.ai/api/v1", api_key=api_key)
    Config.logger.info("Initialized OpenAI client for file selection")

    Config.logger.info("Generating file structure")
    file_paths = generate_file_structure(codebase_path)

    Config.logger.info("Selecting relevant files")
    selected_files = select_relevant_files(client, file_paths, codebase_path)
    if not selected_files:
        Config.logger.warning("No relevant files selected for analysis")

    return {
        "selected_files": selected_files,
        "codebase_path": str(codebase_path),
        "actor_id": actor_id,
        "repo_name": repo_name or codebase_path.name,
    }


def _workspace_root(workspace_id: Optional[str]) -> Path:
    if workspace_id:
        root = BASE_WORKSPACE_DIR / workspace_id
    else:
        root = BASE_WORKSPACE_DIR / f"workspace_{uuid.uuid4().hex[:8]}"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _detect_codebase_root(extract_dir: Path) -> Path:
    subdirs = [d for d in extract_dir.iterdir() if d.is_dir()]
    if len(subdirs) == 1:
        return subdirs[0]
    return extract_dir
