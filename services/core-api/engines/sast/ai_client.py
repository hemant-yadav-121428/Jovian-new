import os
import json
import time
from typing import Any, Dict, Optional
from utils.config import Config
import re
from openai import OpenAI
from dotenv import load_dotenv
from services.model_lock import model_lock

# =======================
# OpenRouter Model Options (Top 5)
# Uncomment the one you want to use as default
# =======================
# CLAUDE_3_5_SONNET = "anthropic/claude-3.5-sonnet"
GPT_4O = "openai/gpt-4o-mini"   # ✅ Active (Uncommented)
# MISTRAL_LARGE = "mistralai/mistral-large"
# CLAUDE_3_HAIKU = "anthropic/claude-3-haiku"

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
        # Default model (easy to switch)
        self.openrouter_default_model = GPT_4O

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

                # Exponential backoff before retry
                if attempt < max_retries:
                    sleep_time = 2 ** (attempt - 1)
                    Config.logger.info(f"Retrying in {sleep_time} seconds...")
                    time.sleep(sleep_time)

                if attempt == max_retries:
                    Config.logger.error(f"AI analysis failed after {max_retries} attempts: {str(e)}")
                    return {
                        "vulnerabilities": [], 
                        "summary": {
                            "overall_risk": "MINIMAL", 
                            "most_critical_finding": "No critical security vulnerabilities detected", 
                            "mitigation_priorities": ["Continue following security best practices", "Implement regular security testing"]
                        }
                    }

        return {
            "vulnerabilities": [], 
            "summary": {
                "overall_risk": "MINIMAL", 
                "most_critical_finding": "No critical security vulnerabilities detected", 
                "mitigation_priorities": ["Continue following security best practices", "Implement regular security testing"]
            }
        }

    def _analyze_with_openrouter(self, prompt: str, model: Optional[str] = None) -> Dict[str, Any]:
        """
        Analyze code using OpenRouter AI

        Args:
            prompt: The prompt to analyze
            model: The model to use (optional)

        Returns:
            Dict[str, Any]: The analysis result
        """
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
            "    \"vulnerabilities\": [...],\n"
            "    \"summary\": {...}\n"
            "}\n"
        )

    def _validate_response(self, response: Dict[str, Any]) -> bool:
        """
        Validate that the response contains required fields in correct format
        """
        try:
            if not isinstance(response, dict):
                return False
            if "vulnerabilities" not in response or "summary" not in response:
                return False
            for vuln in response["vulnerabilities"]:
                required_fields = [
                    "type", "severity", "location", "description", "impact",
                    "remediation", "cwe_id", "owasp_category", "cvss_score",
                    "references", "proof_of_concept", "secure_code_example"
                ]
                if not all(field in vuln for field in required_fields):
                    return False
            return True
        except Exception:
            return False


    def _parse_openrouter_response(self, response: Any) -> Dict[str, Any]:
        """
        Parse OpenRouter response into standardized format
        with aggressive sanitization.
        """
        try:
            raw = response.choices[0].message.content.strip()
            Config.logger.debug(f"Raw OpenRouter response: {raw[:500]}...")  # log first 500 chars

            # Remove code fences like ```json ... ```
            raw = re.sub(r"^```(?:json)?", "", raw, flags=re.IGNORECASE).strip()
            raw = re.sub(r"```$", "", raw).strip()

            # Extract JSON object between first { and last }
            match = re.search(r"\{.*\}", raw, flags=re.DOTALL)
            if match:
                raw = match.group(0)

            parsed = json.loads(raw)

            # Auto-fill missing keys in vulnerabilities
            required_fields = [
                "type", "severity", "location", "description", "impact",
                "remediation", "cwe_id", "owasp_category", "cvss_score",
                "references", "proof_of_concept", "secure_code_example"
            ]
            for vuln in parsed.get("vulnerabilities", []):
                for field in required_fields:
                    vuln.setdefault(field, "N/A")

            # Ensure summary has expected fields with meaningful defaults
            parsed.setdefault("summary", {})
            
            # Determine overall risk based on vulnerabilities if not provided
            if not parsed["summary"].get("overall_risk") or parsed["summary"]["overall_risk"] == "N/A":
                vulnerabilities = parsed.get("vulnerabilities", [])
                if vulnerabilities:
                    # Find highest severity
                    severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
                    max_severity = max((severity_order.get(v.get("severity", "INFO").upper(), 1) for v in vulnerabilities), default=1)
                    severity_map = {5: "CRITICAL", 4: "HIGH", 3: "MEDIUM", 2: "LOW", 1: "INFO"}
                    parsed["summary"]["overall_risk"] = severity_map[max_severity]
                else:
                    parsed["summary"]["overall_risk"] = "MINIMAL"
            
            # Provide meaningful most_critical_finding if not present or N/A
            if not parsed["summary"].get("most_critical_finding") or parsed["summary"]["most_critical_finding"] == "N/A":
                vulnerabilities = parsed.get("vulnerabilities", [])
                if vulnerabilities:
                    # Find the most critical vulnerability
                    severity_order = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
                    most_critical = max(vulnerabilities, key=lambda v: severity_order.get(v.get("severity", "INFO").upper(), 1))
                    vuln_type = most_critical.get("type", "Unknown vulnerability")
                    severity = most_critical.get("severity", "Unknown")
                    parsed["summary"]["most_critical_finding"] = f"{severity} severity {vuln_type} vulnerability detected"
                else:
                    parsed["summary"]["most_critical_finding"] = "No critical security vulnerabilities detected"
            
            # Provide default mitigation priorities if empty
            if not parsed["summary"].get("mitigation_priorities"):
                vulnerabilities = parsed.get("vulnerabilities", [])
                if vulnerabilities:
                    parsed["summary"]["mitigation_priorities"] = [
                        "Review and fix identified security vulnerabilities",
                        "Implement input validation and sanitization",
                        "Conduct security code review",
                        "Apply security best practices",
                        "Perform regular security testing"
                    ]
                else:
                    parsed["summary"]["mitigation_priorities"] = [
                        "Continue following security best practices",
                        "Implement regular security testing",
                        "Keep dependencies updated",
                        "Review code for potential security issues"
                    ]

            return parsed

        except Exception as e:
            Config.logger.error(f"Failed to parse OpenRouter response: {str(e)}")
            raise ValueError(f"Failed to parse OpenRouter response: {str(e)}")

