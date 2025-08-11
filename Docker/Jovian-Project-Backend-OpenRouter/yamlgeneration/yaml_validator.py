from utils.config import Config
import yaml
import os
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
import os
import yaml
from utils.config import Config
from threading import Lock

model_lock = Lock()  # Ensure thread safety for model calls

def validate_and_save_yaml(client, yaml_content: str) -> None:
    """
    Validate YAML content and save to file.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        yaml_content: YAML content to validate.

    Raises:
        ValueError: If validation or saving fails.
    """
    # --- Step 1: Clean incoming YAML content ---
    yaml_content = yaml_content.strip()
    if yaml_content.startswith("```yaml"):
        yaml_content = yaml_content[len("```yaml"):].strip()
    elif yaml_content.startswith("```"):
        yaml_content = yaml_content[len("```"):].strip()
    if yaml_content.endswith("```"):
        yaml_content = yaml_content.rsplit("```", 1)[0].strip()

    Config.logger.info(f"Cleaned input YAML content: {yaml_content}")

    # --- Step 2: Load prompt template ---
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "config", "correction_prompt.txt")
    prompt_template = load_prompt(prompt_path)

    errors = ""
    try:
        yaml.safe_load(yaml_content)
    except yaml.YAMLError as e:
        errors = str(e)
        Config.logger.warning(f"Initial YAML parsing failed: {errors}")

    try:
        prompt = prompt_template.format(yaml_content=yaml_content, errors=errors)
    except KeyError as e:
        Config.logger.warning(f"Prompt placeholder {e} not provided; using yaml_content only")
        prompt = prompt_template.replace("{errors}", errors).replace("{yaml_content}", yaml_content)

    Config.logger.info("Using OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    # --- Step 3: Ask model to validate/correct YAML ---
    try:
        Config.logger.info("Validating YAML with model")
        with model_lock:
            response = client.chat.completions.create(
                model="deepseek/deepseek-chat-v3-0324:free",
                messages=[{"role": "user", "content": prompt}],
                max_tokens=4000,
                extra_headers={
                    "HTTP-Referer": "your-site-url",
                    "X-Title": "your-site-name"
                }
            )

        resp_dict = response if isinstance(response, dict) else response.model_dump()
        Config.logger.debug(f"Raw model response: {resp_dict}")

        if "error" in resp_dict:
            raise ValueError(f"Model API returned error: {resp_dict['error']}")

        choices = resp_dict.get("choices")
        if not choices or not choices[0].get("message") or not choices[0]["message"].get("content"):
            raise ValueError("Model API returned no choices or empty content")

        corrected_yaml = choices[0]["message"]["content"].strip()

        if not corrected_yaml:
            raise ValueError("Model returned empty corrected YAML")

        os.makedirs("output", exist_ok=True)
        with open("output/corrected_yaml_response.yaml", "w", encoding="utf-8") as f:
            f.write(corrected_yaml)

        # --- Step 4: Clean corrected YAML from model ---
        if corrected_yaml.startswith("```yaml"):
            corrected_yaml = corrected_yaml[len("```yaml"):].strip()
        elif corrected_yaml.startswith("```"):
            corrected_yaml = corrected_yaml[len("```"):].strip()
        if corrected_yaml.endswith("```"):
            corrected_yaml = corrected_yaml.rsplit("```", 1)[0].strip()

        # --- Step 5: Check for generic project name ---
        try:
            parsed_yaml = yaml.safe_load(corrected_yaml)
            project_name = parsed_yaml.get("Description", {}).get("Name", "")
            if not project_name or project_name in ["Example System", ""]:
                Config.logger.warning("Invalid or generic project name detected; attempting correction")
                correction_prompt = (
                    "Correct the following YAML to describe a software application. "
                    "Ensure Description.Name is a non-empty, specific project name derived from the repository context, "
                    "Type is appropriate (e.g., 'Web Application', 'API'), "
                    "and components reflect the application structure. "
                    "Avoid generic terms like 'Example System'. "
                    "Return only the corrected YAML:\n" + corrected_yaml
                )
                with model_lock:
                    resp2 = client.chat.completions.create(
                        model="deepseek/deepseek-chat-v3-0324:free",
                        messages=[{"role": "user", "content": correction_prompt}],
                        max_tokens=4000,
                        extra_headers={
                            "HTTP-Referer": "your-site-url",
                            "X-Title": "your-site-name"
                        }
                    )
                resp2_dict = resp2 if isinstance(resp2, dict) else resp2.model_dump()
                if "error" in resp2_dict:
                    raise ValueError(f"Correction model call returned error: {resp2_dict['error']}")
                choices2 = resp2_dict.get("choices")
                if choices2 and choices2[0].get("message") and choices2[0]["message"].get("content"):
                    corrected_yaml = choices2[0]["message"]["content"].strip()
                    with open("output/corrected_yaml_response.yaml", "a", encoding="utf-8") as f:
                        f.write("\n---\n" + corrected_yaml)
        except yaml.YAMLError:
            pass  # Will handle later if still invalid

        # --- Step 6: Final YAML syntax validation ---
        try:
            yaml.safe_load(corrected_yaml)
        except yaml.YAMLError as e:
            Config.logger.warning(f"YAML validation failed: {e}. Saving raw yaml_content as fallback")
            with open("output/architecture.yaml", "w", encoding="utf-8") as f:
                f.write(yaml_content)
            Config.logger.info("Raw YAML saved to output/architecture.yaml as fallback")
            return

        # --- Step 7: Save final validated YAML ---
        with open("output/architecture.yaml", "w", encoding="utf-8") as f:
            f.write(corrected_yaml)
        Config.logger.info("YAML validated and saved to output/architecture.yaml")

    except Exception as e:
        Config.logger.error(f"Failed to validate or save YAML: {e}")
        raise ValueError(f"Failed to validate or save YAML: {e}")
