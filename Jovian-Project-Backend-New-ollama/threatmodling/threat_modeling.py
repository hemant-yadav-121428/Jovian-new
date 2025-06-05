import json
import requests
import re
from datetime import datetime
from config import Config

class ThreatModeling:
    """
    A class to perform AI-based threat modeling using Ollama Mistral and the STRIDE methodology.
    """

    def __init__(self, service_description: str, temperature: float = 0.2):
        """
        Initializes the ThreatModeling class.

        Args:
            service_description (str): Description of the service to analyze.
            temperature (float, optional): Temperature setting for randomness in AI responses.
        """
        self.service_description = service_description
        self.temperature = temperature
        self.base_url = Config.OLLAMA_SERVICE_URL  # Remote Ollama Server URL

    def generate_threat_modeling(self) -> tuple[bool, str]:
        """
        Generates a threat modeling report using Ollama AI.

        Returns:
            Tuple[bool, str]: Success status and the generated JSON report or an error message.
        """
        # Define the current date
        current_date = datetime.now().strftime("%Y-%m-%d")

        # Keep the original prompt from your code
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
                    "validator": "Ollama Mistral"
                }}
            ]
        }}

        **Service data**:
        {json.dumps(self.service_description, indent=2)}
        """

        payload = {
            "model": "mistral",
            "prompt": prompt,
            "stream": False
        }

        try:
            # Send request to the remote Ollama server
            response = requests.post(f"{self.base_url}/api/generate", json=payload)
            response.raise_for_status()  # Raise error for failed requests

            # Extract raw response
            response_data = response.json()
            raw_output = response_data.get("response", "").strip()

            # Log the full response for debugging
            Config.logger.info(f"🔍 RAW RESPONSE FROM OLLAMA:\n{raw_output}")

            # Clean response if it's wrapped in markdown (```json ... ```)
            json_match = re.search(r'```json\n(.*?)\n```', raw_output, re.DOTALL)
            if json_match:
                raw_output = json_match.group(1).strip()

            # Validate JSON format
            try:
                formatted_json = json.dumps(json.loads(raw_output), indent=4)
                return True, formatted_json
            except json.JSONDecodeError:
                Config.logger.error("❌ Invalid JSON format received from Ollama.")
                return False, "Error: Invalid JSON format from AI response."

        except requests.exceptions.RequestException as e:
            Config.logger.error(f"❌ Error connecting to Ollama: {str(e)}")
            return False, f"Error: Could not connect to Ollama server."

