import os
import json
from typing import Any, Dict, Optional
from utils.config import Config
from openai import OpenAI
from dotenv import load_dotenv
from services.model_lock import model_lock

class AIClient:
    def __init__(self) -> None:
        """
        Initialize OpenRouter AI client with API key from environment variables
        """
        load_dotenv()  # Load environment variables from .env file
        Config.logger.info("Initializing OpenRouter AI client...")
        self.openrouter_api_key = os.getenv("OPENROUTER_API_KEY")
        if not self.openrouter_api_key:
            Config.logger.error("OPENROUTER_API_KEY not set in environment variables")
            raise ValueError("OPENROUTER_API_KEY not set in environment variables")
        self.client = OpenAI(
            base_url="https://openrouter.ai/api/v1",
            api_key=self.openrouter_api_key,
        )
        self.openrouter_default_model = "deepseek/deepseek-chat-v3-0324:free"

    def analyze_security(self, prompt: str, model: Optional[str] = None, max_retries: int = 3) -> Dict[str, Any]:
        """
        Analyze code for security vulnerabilities using OpenRouter AI

        Args:
            prompt: The prompt to analyze
            model: The model to use for analysis (optional)
            max_retries: Number of retry attempts for failed analysis

        Returns:
            Dict[str, Any]: The analysis result
        """
        for attempt in range(1, max_retries + 1):
            try:
                response = self._analyze_with_openrouter(prompt, model)
                if self._validate_response(response):
                    return response
                Config.logger.warning(f"Attempt {attempt}/{max_retries} failed: Invalid response format")
            except Exception as e:
                Config.logger.warning(f"Attempt {attempt}/{max_retries} failed: {str(e)}")
                if attempt == max_retries:
                    Config.logger.error(f"AI analysis failed after {max_retries} attempts: {str(e)}")
                    return {"vulnerabilities": []}
        return {"vulnerabilities": []}


    def _analyze_with_openrouter(self, prompt: str, model: Optional[str] = None) -> Dict[str, Any]:
        """
        Analyze code using OpenRouter AI

        Args:
            prompt: The prompt to analyze
            model: The model to use (optional)

        Returns:
            Dict[str, Any]: The analysis result
        """
        TOTAL_TOKEN_LIMIT = 131071 # For deepseek-chat-v3-0324

        system_prompt = self._get_system_prompt()
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt}
        ]

        with model_lock:
            response = self.client.chat.completions.create(
                model=model or self.openrouter_default_model,
                messages=messages,
                max_tokens=4000,
                temperature=0.1,
                extra_headers={
                    "HTTP-Referer": "your-site-url",  # Optional
                    "X-Title": "your-site-name"       # Optional
                }
            )

        return self._parse_openrouter_response(response)

    def _get_system_prompt(self) -> str:
        """
        Get the system prompt for security analysis

        Returns:
            str: The system prompt
        """
        return (
            "You are a security expert performing code analysis.\n"
            "Analyze the provided code for security vulnerabilities, focusing on:\n"
            "1. OWASP Top 10 vulnerabilities\n"
            "2. SANS Top 25 vulnerabilities\n"
            "3. Language-specific security issues\n"
            "4. Security best practices\n\n"
            "IMPORTANT:\n"
            "- Respond ONLY with a valid JSON object, never markdown, code blocks, or explanations.\n"
            "- Your response MUST be a valid Python dictionary that can be parsed by json.loads().\n"
            "- DO NOT include ```json, ``` or any other formatting markers.\n"
            "- DO NOT include any text before or after the JSON object.\n"
            "- Ensure all required fields are present in every vulnerability object; use \"N/A\" if not applicable.\n"
            "- Validate your output before sending to ensure it is valid JSON and matches the required structure.\n\n"
            "The response must follow this structure:\n"
            "{\n"
            "    \"vulnerabilities\": [\n"
            "        {\n"
            "            \"id\": \"unique_id\",\n"
            "            \"type\": \"VULNERABILITY_TYPE_NAME_WITH_UNDERSCORES eg. FORMAT_STRING, INSECURE_DIRECT_OBJECT_REFERENCE\",\n"
            "            \"severity\": \"SEVERITY_LEVEL(CRITICAL/HIGH/MEDIUM/LOW/INFO)\",\n"
            "            \"confidence\": 0.0-1.0,\n"
            "            \"location\": {\n"
            "                \"file_path\": \"file name\",\n"
            "                \"start_line\": line_number,\n"
            "                \"end_line\": line_number,\n"
            "                \"start_col\": column_number,\n"
            "                \"end_col\": column_number,\n"
            "                \"context\": \"code_snippet\"\n"
            "            },\n"
            "            \"description\": \"Detailed description of the vulnerability\",\n"
            "            \"impact\": \"Potential impact of exploitation\",\n"
            "            \"remediation\": \"How to fix the vulnerability\",\n"
            "            \"cwe_id\": \"CWE_ID\",\n"
            "            \"owasp_category\": \"OWASP CATEGORY (Format example: A10:2021 - Server-Side Request Forgery (SSRF))\",\n"
            "            \"cvss_score\": \"CVSS_SCORE\",\n"
            "            \"references\": [\"REFERENCE_URL_1\", \"REFERENCE_URL_2\"],\n"
            "            \"proof_of_concept\": \"POC_CODE\",\n"
            "            \"secure_code_example\": \"SECURE_CODE_EXAMPLE\",\n"
            "            \"prerequisites\": [\"List of prerequisites for exploitation\"],\n"
            "            \"attacker_skill_level\": \"HIGH/MEDIUM/LOW\",\n"
            "            \"public_exploit\": \"URL or N/A\"\n"
            "        }\n"
            "    ],\n"
            "    \"summary\": {\n"
            "        \"overall_risk\": \"CRITICAL/HIGH/MEDIUM/LOW\",\n"
            "        \"most_critical_finding\": \"id with description\",\n"
            "        \"mitigation_priorities\": [\"id1\", \"id2\", ...]\n"
            "    }\n"
            "}\n\n"
            "Note: All fields must be present, use \"N/A\" if not applicable. Provide explicit code snippets and line numbers for each finding. Data flow and taint analysis should be step-by-step with references to code lines. If a vulnerability matches a predefined type, use that type.\n"
            "Double-check that your output is valid JSON and matches the required structure before sending."
        )

    def _validate_response(self, response: Dict[str, Any]) -> bool:
        """
        Validate that the response contains required fields in correct format

        Args:
            response: The response to validate

        Returns:
            bool: True if the response is valid, False otherwise
        """
        try:
            if not isinstance(response, dict):
                return False

            if "vulnerabilities" not in response:
                return False

            for vuln in response["vulnerabilities"]:
                required_fields = ["type", "severity", "location", "description", "impact", "remediation", "cwe_id", "owasp_category", "cvss_score", "references", "proof_of_concept", "secure_code_example"]
                if not all(field in vuln for field in required_fields):
                    return False

            return True
        except Exception:
            return False

    def _parse_openrouter_response(self, response: Any) -> Dict[str, Any]:
        """
        Parse OpenRouter response into standardized format

        Args:
            response: The OpenRouter response

        Returns:
            Dict[str, Any]: The parsed response
        """
        try:
            content = response.choices[0].message.content
            Config.logger.debug(f"Raw OpenRouter response: {response}")
            content = content.strip()
            # Remove markdown code fences if present
            if content.startswith("```json"):
                content = content[7:].rstrip("```").strip()
            elif content.startswith("```"):
                content = content[3:].rstrip("```").strip()
            parsed = json.loads(content)
            return parsed
        except Exception as e:
            Config.logger.error(f"Failed to parse OpenRouter response: {str(e)}")
            raise ValueError(f"Failed to parse OpenRouter response: {str(e)}")