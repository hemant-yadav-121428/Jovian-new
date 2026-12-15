from utils.config import Config
import os
import time
from typing import Dict, Set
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


def process_file_contents(
    client,
    file_paths: Set[str],
    codebase_path: Path,
    max_retries: int = 3,
    retry_delay: int = 2
) -> Dict[str, str]:
    """
    Process the contents of selected files to generate summaries.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        file_paths: Set of file paths to process.
        codebase_path: Root path of the codebase.
        max_retries: Maximum retries for API calls.
        retry_delay: Delay in seconds between retries.

    Returns:
        Dict mapping file paths to their summaries.
    """
    summaries = {}

    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "prompts", "content_summary_prompt.txt")
    prompt_template = load_prompt(prompt_path)

    Config.logger.info(f"Using OpenAI client with OpenRouter API, model: {GPT_4O}")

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

            # --- Retry loop for model call ---
            summary = None
            for attempt in range(1, max_retries + 1):
                try:
                    with model_lock:
                        response = client.chat.completions.create(
                            model=GPT_4O,  # 🔹 Active model
                            messages=[{"role": "user", "content": prompt}],
                            max_tokens=1000,
                            extra_headers={
                                "HTTP-Referer": "your-site-url",
                                "X-Title": "your-site-name"
                            }
                        )

                    resp_dict = response if isinstance(response, dict) else response.model_dump()
                    Config.logger.debug(f"Raw model response for {file_path}, attempt {attempt}: {resp_dict}")

                    # Validate response
                    if "error" in resp_dict:
                        raise ValueError(f"Model API error: {resp_dict['error']}")

                    choices = resp_dict.get("choices")
                    if not choices or not choices[0].get("message") or not choices[0]["message"].get("content"):
                        raise ValueError("Model API returned no choices or empty content")

                    summary = choices[0]["message"]["content"].strip()
                    if not summary:
                        raise ValueError("Model returned empty summary")

                    # ✅ Success → break retry loop
                    break

                except Exception as e:
                    Config.logger.error(f"❌ Attempt {attempt} failed for {file_path}: {e}")
                    if attempt < max_retries:
                        time.sleep(retry_delay)
                    else:
                        Config.logger.error(f"Giving up on {file_path} after {max_retries} attempts")

            if summary:
                summaries[file_path] = summary
                Config.logger.info(f"✅ Summary generated for {file_path}")

        except Exception as e:
            Config.logger.error(f"Failed to process {file_path}: {e}")
            continue

    return summaries
