from utils.config import Config
import os
from typing import List, Set
from pathlib import Path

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

def select_relevant_files(client, file_paths: List[str], codebase_path: Path) -> Set[str]:
    """
    Select relevant files from the codebase using the model.

    Args:
        client: OpenAI client instance (configured for OpenRouter API).
        file_paths (List[str]): List of file paths in the codebase.
        codebase_path (Path): Root path of the codebase.

    Returns:
        Set[str]: Set of selected file paths.

    Raises:
        ValueError: If model response is invalid or file selection fails.
    """
    # Load file selection prompt
    base_dir = os.path.dirname(os.path.abspath(__file__))
    prompt_path = os.path.join(base_dir, "config", "file_selection_prompt.txt")
    prompt_template = load_prompt(prompt_path)
    
    # Format file paths into a string
    file_list = "\n".join(file_paths)
    try:
        prompt = prompt_template.format(file_list=file_list)
    except KeyError as e:
        Config.logger.error(f"Prompt formatting failed: missing placeholder {e}")
        raise ValueError(f"Prompt formatting failed: missing placeholder {e}")

    # Log client configuration for debugging
    Config.logger.info("Using OpenAI client with OpenRouter API, model: deepseek/deepseek-chat-v3-0324:free")

    # Send to model for file selection using conversational task
    try:
        Config.logger.info("Selecting relevant files with model")
        response = client.chat.completions.create(
            model="deepseek/deepseek-chat-v3-0324:free",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=2000,
            extra_headers={
                "HTTP-Referer": "your-site-url",  # Optional: replace with your site URL
                "X-Title": "your-site-name"       # Optional: replace with your site name
            }
        )
        response_text = response.choices[0].message.content
        Config.logger.info(f"Model response: {response}")

        if not response_text.strip():
            Config.logger.error("Model returned empty response for file selection")
            raise ValueError("Model returned empty response for file selection")

        # Parse response (expecting newline-separated file paths)
        selected_files = {line.strip() for line in response_text.splitlines() if line.strip() in file_paths}
        if not selected_files:
            Config.logger.warning("No valid files selected by model")
        else:
            Config.logger.info(f"Selected {len(selected_files)} files: {selected_files}")
        return selected_files

    except Exception as e:
        Config.logger.error(f"Model inference failed for file selection: {str(e)}")
        raise ValueError(f"Model inference failed for file selection: {str(e)}")