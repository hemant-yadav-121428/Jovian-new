from utils.config import Config
import os
import time
from typing import List, Set
from pathlib import Path
from services.model_lock import model_lock

# ==============================
# 🔹 MODEL CONSTANTS (comment/uncomment to switch)
# ==============================

# CLAUDE_3_5_SONNET = "anthropic/claude-3.5-sonnet"
GPT_4O = "openai/gpt-4o-mini"   # ✅ Active (Uncommented)
# MISTRAL_LARGE = "mistralai/mistral-large"
# CLAUDE_3_HAIKU = "anthropic/claude-3-haiku"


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


def select_relevant_files(
    client,
    file_paths: List[str],
    codebase_path: Path,
    max_retries: int = 3,
    retry_delay: int = 2
) -> Set[str]:
    """
    Select relevant files from the codebase using the model.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        file_paths (List[str]): List of file paths in the codebase.
        codebase_path (Path): Root path of the codebase.
        max_retries (int): Maximum number of retries for API calls.
        retry_delay (int): Delay in seconds between retries.

    Returns:
        Set[str]: Set of selected file paths.

    Raises:
        ValueError: If model response is invalid or file selection fails.
    """
    # --- Step 1: Load file selection prompt ---
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "prompts", "file_selection_prompt.txt")
    prompt_template = load_prompt(prompt_path)

    file_list = "\n".join(file_paths)
    try:
        prompt = prompt_template.format(file_list=file_list)
    except KeyError as e:
        Config.logger.error(f"Prompt formatting failed: missing placeholder {e}")
        raise ValueError(f"Prompt formatting failed: missing placeholder {e}")

    Config.logger.info(f"Using OpenAI client with OpenRouter API, model: {GPT_4O}")

    # --- Step 2: Retry loop for model call ---
    for attempt in range(1, max_retries + 1):
        try:
            Config.logger.info(f"Selecting relevant files with model (Attempt {attempt})")
            with model_lock:
                response = client.chat.completions.create(
                    model=GPT_4O,  # 🔹 Active model
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=2000,
                    extra_headers={
                        "HTTP-Referer": "your-site-url",
                        "X-Title": "your-site-name"
                    }
                )

            # Convert to dict for safe parsing
            resp_dict = response if isinstance(response, dict) else response.model_dump()
            Config.logger.debug(f"Raw model response: {resp_dict}")

            # --- Step 3: Validate response structure ---
            if "error" in resp_dict:
                raise ValueError(f"Model API returned error: {resp_dict['error']}")
            choices = resp_dict.get("choices")
            if not choices or not choices[0].get("message") or not choices[0]["message"].get("content"):
                raise ValueError("Model API returned no choices or empty content")

            response_text = choices[0]["message"]["content"].strip()
            if not response_text:
                raise ValueError("Model returned empty response for file selection")

            # --- Step 4: Parse response ---
            selected_files = {
                line.strip()
                for line in response_text.splitlines()
                if line.strip() in file_paths
            }

            if not selected_files:
                Config.logger.warning("No valid files selected by model")
            else:
                Config.logger.info(f"Selected {len(selected_files)} files: {selected_files}")

            return selected_files

        except Exception as e:
            Config.logger.error(f"❌ Attempt {attempt} failed: {e}")
            if attempt < max_retries:
                time.sleep(retry_delay)
            else:
                raise ValueError(f"Model inference failed for file selection after {max_retries} attempts: {e}")
