from utils.config import Config
import os
from typing import Dict, Set
from pathlib import Path
from services.model_lock import model_lock

def load_prompt(template_path: str) -> str:
    """
    Load a prompt template from a file.

    Args:
        template_path (str): Path to the prompt template file.

    Returns:
        str: Content of the prompt template.

    Raises:
        FileNotFoundError: If the prompt file is not found.
    """
    try:
        with open(template_path, 'r') as file:
            return file.read()
    except FileNotFoundError:
        Config.logger.error(f"Prompt file {template_path} not found")
        raise

def process_file_contents(client, file_paths: Set[str], codebase_path: Path) -> Dict[str, str]:
    """
    Process the contents of selected files to generate summaries.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        file_paths: Set of file paths to process.
        codebase_path: Root path of the codebase.

    Returns:
        Dict mapping file paths to their summaries.
    """
    summaries = {}

    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "config", "content_summary_prompt.txt")
    prompt_template = load_prompt(prompt_path)

    Config.logger.info("Using OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    for file_path in file_paths:
        try:
            # Read file
            full_path = codebase_path / file_path
            with open(full_path, 'r', encoding='utf-8') as file:
                content = file.read()

            # Format prompt
            try:
                prompt = prompt_template.format(file_content=content, file_path=file_path)
            except KeyError as e:
                Config.logger.error(f"Prompt formatting failed for {file_path}: missing placeholder {e}")
                continue

            Config.logger.info(f"Processing file: {file_path}")

            # Model call
            with model_lock:
                response = client.chat.completions.create(
                    model="deepseek/deepseek-chat-v3-0324:free",
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=1000,
                    extra_headers={
                        "HTTP-Referer": "your-site-url",
                        "X-Title": "your-site-name"
                    }
                )

            # Convert to dict if needed
            resp_dict = response if isinstance(response, dict) else response.model_dump()
            Config.logger.debug(f"Raw model response for {file_path}: {resp_dict}")

            # Validate response
            if "error" in resp_dict:
                Config.logger.warning(f"Model API returned error for {file_path}: {resp_dict['error']}")
                continue
            choices = resp_dict.get("choices")
            if not choices or not choices[0].get("message") or not choices[0]["message"].get("content"):
                Config.logger.warning(f"Model returned no valid content for {file_path}")
                continue

            summary = choices[0]["message"]["content"].strip()
            if not summary:
                Config.logger.warning(f"Model returned empty summary for {file_path}")
                continue

            summaries[file_path] = summary
            Config.logger.info(f"Summary generated for {file_path}")

        except Exception as e:
            Config.logger.error(f"Failed to process {file_path}: {e}")
            continue

    return summaries
