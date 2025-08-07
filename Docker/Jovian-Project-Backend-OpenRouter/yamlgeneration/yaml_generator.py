from utils.config import Config
from typing import Dict
import os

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

def generate_yaml(client, summaries: Dict[str, str]) -> str:
    """
    Generate YAML content from file summaries.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        summaries: Dict mapping file paths to summaries.

    Returns:
        YAML content as a string.
    """
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "config", "yaml_generation_prompt.txt")
    prompt_template = load_prompt(prompt_path)
    
    summary_text = "\n".join(f"{path}: {summary}" for path, summary in summaries.items())
    Config.logger.info(f"File summaries: {summary_text}")
    
    try:
        prompt = prompt_template.format(summaries=summary_text)
        Config.logger.info(f"Model prompt: {prompt[:1000]}...")
    except KeyError as e:
        Config.logger.error(f"Prompt formatting failed: missing placeholder {e}")
        raise ValueError(f"Prompt formatting failed: missing placeholder {e}")

    Config.logger.info("Using OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    try:
        Config.logger.info("Generating YAML with model")
        response = client.chat.completions.create(
            model="deepseek/deepseek-chat-v3-0324:free",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=4000,
            extra_headers={
                "HTTP-Referer": "your-site-url",  # Optional: replace with your site URL
                "X-Title": "your-site-name"       # Optional: replace with your site name
            }
        )
        yaml_content = response.choices[0].message.content
        Config.logger.info(f"Model response: {response}")

        if not yaml_content.strip():
            Config.logger.error("Model returned empty YAML content")
            raise ValueError("Model returned empty YAML content")

        # Strip Markdown code block markers
        yaml_content = yaml_content.strip()
        if yaml_content.startswith("```yaml"):
            yaml_content = yaml_content.replace("```yaml", "", 1).strip()
        if yaml_content.endswith("```"):
            yaml_content = yaml_content.rsplit("```", 1)[0].strip()
        Config.logger.info(f"Cleaned YAML content: {yaml_content}")

        # Save raw model response
        os.makedirs("output", exist_ok=True)
        with open("output/raw_yaml_response.yaml", "w", encoding="utf-8") as f:
            f.write(yaml_content)
        Config.logger.info("Saved raw YAML model response to output/raw_yaml_response.yaml")
        
        # Check for generic YAML
        if "Example System" in yaml_content:
            Config.logger.warning("Generic YAML detected; saving summaries as fallback")
            indented_summaries = summary_text.replace('\n', '\n    ')
            fallback_yaml = f"Description:\n  Summaries:\n    {indented_summaries}"
            return fallback_yaml
        
        return yaml_content
    except Exception as e:
        Config.logger.error(f"Failed to generate YAML: {str(e)}")
        raise ValueError(f"Failed to generate YAML: {str(e)}")