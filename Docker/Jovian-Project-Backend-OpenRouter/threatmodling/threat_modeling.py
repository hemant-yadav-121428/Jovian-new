import json
import re
import os
import time
from datetime import datetime, timedelta, timezone
from utils.config import Config
from services.model_lock import model_lock
from openai import OpenAI

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))

# ==============================
# 🔹 MODEL CONSTANTS (comment/uncomment to switch)
# ==============================

# CLAUDE_3_5_SONNET = "anthropic/claude-3.5-sonnet"
GPT_4O = "openai/gpt-4o-mini"   #  Active (Uncommented)
# MISTRAL_LARGE = "mistralai/mistral-large"
# CLAUDE_3_HAIKU = "anthropic/claude-3-haiku"


class ThreatModeling:
    """
    A class to perform AI-based threat modeling using OpenRouter (OpenAI API compatible) and the STRIDE methodology.
    """

    def __init__(self, service_description: str, temperature: float = 0.2, max_retries: int = 3, retry_delay: int = 2):
        """
        Initializes the ThreatModeling class.

        Args:
            service_description (str): Description of the service to analyze.
            temperature (float, optional): Temperature setting for randomness in AI responses.
            max_retries (int, optional): Maximum number of retries for API calls.
            retry_delay (int, optional): Seconds to wait before retrying.
        """
        self.service_description = service_description
        self.temperature = temperature
        self.max_retries = max_retries
        self.retry_delay = retry_delay

        # Initialize OpenAI client for OpenRouter
        api_key = os.environ.get("OPENROUTER_API_KEY")
        if not api_key:
            Config.logger.error("OPENROUTER_API_KEY not set in environment variables")
            raise ValueError("OPENROUTER_API_KEY not set in environment variables")

        self.client = OpenAI(
            base_url="https://openrouter.ai/api/v1",
            api_key=api_key,
        )

    def generate_threat_modeling(self) -> tuple[bool, str]:
        """
        Generates a threat modeling report using OpenRouter AI.

        Returns:
            Tuple[bool, str]: Success status and the generated JSON report or an error message.
        """
        current_date = datetime.now(IST).strftime("%Y-%m-%d")

        prompt = f"""
        Your task is to perform threat modeling using the STRIDE methodology for the given application. You will strictly follow the steps to generate a response.

        **Steps**:
        1. Use your domain knowledge in cybersecurity and the STRIDE methodology to identify threats for the application.
        2. Assess the risk level for each identified threat as High, Medium, or Low based on the potential impact and likelihood of occurrence.
        3. Provide remediation strategies.
        4. Return output **strictly in JSON format** with no additional text. Do NOT include markdown, explanations, or any surrounding text.

        **Important Format Requirements**:
        - "categories" must contain the **full STRIDE category names**, not abbreviations. Use one or more of the following exactly as needed:
        - "Spoofing"
        - "Tampering"
        - "Repudiation"
        - "Information Disclosure"
        - "Denial of Service"
        - "Elevation of Privilege"

        **Strict JSON Format**:
        {{
            "threats": [
                {{
                    "title": "Threat Title",
                    "description": "Detailed threat description, including how the threat could occur in the context of the application.",
                    "categories": ["Full STRIDE Category Names"],
                    "remediation": "Recommended steps or strategies to mitigate or resolve the threat.",
                    "risk": "High | Medium | Low",
                    "validator": "OpenRouter"
                }}
            ]
        }}

        **Service data**:
        {json.dumps(self.service_description, indent=2)}
        """

        # Retry logic
        for attempt in range(1, self.max_retries + 1):
            try:
                with model_lock:
                    response = self.client.chat.completions.create(
                        model=GPT_4O,  # 🔹 Active model
                        messages=[{"role": "user", "content": prompt}],
                        max_tokens=1500,
                        temperature=self.temperature,
                        extra_headers={
                            "HTTP-Referer": "your-site-url",  # Optional
                            "X-Title": "your-site-name"       # Optional
                        }
                    )

                raw_output = response.choices[0].message.content.strip()
                Config.logger.info(f"🔍 RAW RESPONSE FROM OPENROUTER (Attempt {attempt}):\n{response}")

                # Clean markdown wrapping
                json_match = re.search(r'```json\n(.*?)\n```', raw_output, re.DOTALL)
                if json_match:
                    raw_output = json_match.group(1).strip()

                # Validate JSON
                try:
                    formatted_json = json.dumps(json.loads(raw_output), indent=4)
                    return True, formatted_json
                except json.JSONDecodeError:
                    Config.logger.error("❌ Invalid JSON format received from OpenRouter.")
                    return False, "Error: Invalid JSON format from AI response."

            except Exception as e:
                Config.logger.error(f"❌ Attempt {attempt} - Error connecting to OpenRouter: {str(e)}")
                if attempt < self.max_retries:
                    time.sleep(self.retry_delay)
                else:
                    return False, f"Error: Could not connect to OpenRouter after {self.max_retries} attempts."
