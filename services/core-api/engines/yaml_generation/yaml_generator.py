from utils.config import Config
from typing import Dict
from services.model_lock import model_lock
import os
import time

# ==============================
# Model Constants
# ==============================
# Uncomment the one you want to use
# MODEL_NAME = "deepseek/deepseek-chat-v3-0324:free"
# MODEL_NAME = "anthropic/claude-3.5-sonnet:beta"
# MODEL_NAME = "google/gemini-1.5-pro"
# MODEL_NAME = "mistralai/mistral-large-2407"
MODEL_NAME = "openai/gpt-4o-mini"
# ==============================

def load_prompt(template_path: str) -> str:
    """Load a prompt template from a file."""
    try:
        with open(template_path, 'r') as file:
            return file.read()
    except FileNotFoundError:
        Config.logger.error(f"Prompt file {template_path} not found")
        raise

def generate_yaml(client, summaries: Dict[str, str]) -> str:
    """
    Generate YAML content from file summaries using OpenRouter model API.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        summaries: Dict mapping file paths to summaries.

    Returns:
        YAML content as a string.
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "prompts", "yaml_generation_prompt.txt")
    prompt_template = load_prompt(prompt_path)
    
    summary_text = "\n".join(f"{path}: {summary}" for path, summary in summaries.items())
    Config.logger.info(f"File summaries: {summary_text}")
    
    try:
        prompt = prompt_template.format(summaries=summary_text)
        Config.logger.info(f"Model prompt prepared (first 1000 chars): {prompt[:1000]}...")
    except KeyError as e:
        Config.logger.error(f"Prompt formatting failed: missing placeholder {e}")
        raise ValueError(f"Prompt formatting failed: missing placeholder {e}")

    Config.logger.info(f"Using OpenAI client with OpenRouter API, model: {MODEL_NAME}")

    # Retry logic with exponential backoff
    max_retries = 3
    for attempt in range(max_retries):
        try:
            Config.logger.info(f"Attempt {attempt+1}/{max_retries}: Generating YAML with model {MODEL_NAME}")
            with model_lock:
                response = client.chat.completions.create(
                    model=MODEL_NAME,
                    messages=[{"role": "user", "content": prompt}],
                    max_tokens=4000,
                    extra_headers={
                        "HTTP-Referer": "your-site-url",
                        "X-Title": "your-site-name"
                    }
                )

            # Convert response to dict if needed
            resp_dict = response if isinstance(response, dict) else response.model_dump()
            Config.logger.debug(f"Raw model response: {resp_dict}")

            # Handle error responses
            if "error" in resp_dict:
                raise ValueError(f"Model API returned error: {resp_dict['error']}")

            # Ensure choices exist
            choices = resp_dict.get("choices")
            if not choices or "message" not in choices[0] or "content" not in choices[0]["message"]:
                raise ValueError("Model API returned no choices or empty content")

            yaml_content = choices[0]["message"]["content"]

            if not yaml_content.strip():
                raise ValueError("Model returned empty YAML content")

            # Strip Markdown code block markers
            yaml_content = yaml_content.strip()
            if yaml_content.startswith("```yaml"):
                yaml_content = yaml_content.replace("```yaml", "", 1).strip()
            if yaml_content.endswith("```"):
                yaml_content = yaml_content.rsplit("```", 1)[0].strip()

            os.makedirs("output", exist_ok=True)
            with open("output/raw_yaml_response.yaml", "w", encoding="utf-8") as f:
                f.write(yaml_content)

            Config.logger.info("YAML successfully generated and saved.")
            return yaml_content

        except Exception as e:
            Config.logger.error(f"Attempt {attempt+1} failed: {e}")
            if attempt < max_retries - 1:
                wait_time = 2 ** attempt
                Config.logger.info(f"Retrying after {wait_time} seconds...")
                time.sleep(wait_time)
            else:
                raise ValueError(f"Failed to generate YAML after {max_retries} attempts: {e}")
