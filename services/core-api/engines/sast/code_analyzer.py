from utils.config import Config
import os
import re
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Set

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))


from engines.sast.sast_models import (
    CodeLocation,
    Vulnerability,
    VulnerabilityChain,
    VulnerabilityReport,
    VulnerabilitySeverity
)
from engines.sast.ai_client import AIClient
from engines.sast.code_parser import CodeParser


class CodeAnalyzer:
    """
    CodeAnalyzer class for analyzing code for security vulnerabilities
    """

    def __init__(self) -> None:
        """
        Initialize the code analyzer with caching enabled
        """
        self.ai_client = AIClient()
        self.code_parser = CodeParser()
        self._repo_cache: Dict[str, str] = {}

        # Common attack chains based on vulnerability types
        # Updated attack_chains to use plain strings instead of VulnerabilityType
        self.attack_chains = {
            "SQL_INJECTION": [
                "BROKEN_AUTHENTICATION",
                "SENSITIVE_DATA_EXPOSURE",
                "BROKEN_ACCESS_CONTROL"
            ],
            "CROSS_SITE_SCRIPTING": [
                "BROKEN_AUTHENTICATION",
                "CSRF",
                "SENSITIVE_DATA_EXPOSURE"
            ],
            "BROKEN_AUTHENTICATION": [
                "BROKEN_ACCESS_CONTROL",
                "SENSITIVE_DATA_EXPOSURE",
                "INSECURE_DIRECT_OBJECT_REFERENCE"
            ],
            "PATH_TRAVERSAL": [
                "FILE_INCLUSION",
                "REMOTE_CODE_EXECUTION",
                "SENSITIVE_DATA_EXPOSURE"
            ],
            "INSECURE_DESERIALIZATION": [
                "REMOTE_CODE_EXECUTION",
                "OS_COMMAND_INJECTION",
                "CODE_INJECTION"
            ]
        }

    def analyze_code(self, code_content: str, filename: str) -> VulnerabilityReport:
        """
        Analyze a single file for security vulnerabilities with improved validation.
        Empty files are ignored and return an empty report.

        Args:
            code_content: The code content to analyze
            filename: The name of the file

        Returns:
            VulnerabilityReport: The vulnerability report, empty for empty files
        """
        # Check for empty file
        if not code_content or not isinstance(code_content, str) or code_content.isspace():
            Config.logger.info(f"Skipping empty file: {filename}")
            return VulnerabilityReport(
                file_name=filename,
                vulnerabilities=[],
                chained_vulnerabilities=[],
                timestamp=datetime.now(IST)
            )

        # Validate filename
        if not filename or not isinstance(filename, str) or filename.isspace():
            raise ValueError("Filename must be a non-empty string")

        # Parse the code to get relevant information
        try:
            parsed_code = self.code_parser.parse(code_content, filename)
        except Exception as e:
            Config.logger.error(f"Failed to parse code: {str(e)}")
            raise ValueError(f"Invalid code content: {str(e)}")

        # Generate and validate the security analysis prompt
        analysis_prompt = self._generate_security_prompt(parsed_code)
        if not analysis_prompt:
            raise ValueError("Failed to generate analysis prompt")

        # Get AI analysis with retry logic
        try:
            analysis_result = self._get_analysis_with_retry(analysis_prompt)
        except Exception as e:
            Config.logger.error(f"AI analysis failed: {str(e)}")
            raise RuntimeError(f"Security analysis failed: {str(e)}")

        # Process and validate vulnerabilities
        vulnerabilities = self._process_ai_response(analysis_result)

        # Chain vulnerabilities to find compound risks
        chained_vulnerabilities = self._chain_vulnerabilities(vulnerabilities)


        # Create and return the report
        report = VulnerabilityReport(
            file_name=filename,
            vulnerabilities=vulnerabilities,
            chained_vulnerabilities=chained_vulnerabilities,
            timestamp=datetime.now(IST)
        )

        # Calculate summary statistics
        report.calculate_summary()
        report.calculate_risk_score()
        report.add_summary(analysis_result)

        return report

    def _get_analysis_with_retry(self, prompt: str, max_retries: int = 3) -> Dict[str, Any]:
        """
        Get AI analysis with retry logic and caching

        Args:
            prompt: The analysis prompt
            max_retries: Maximum number of retry attempts

        Returns:
            Dict[str, Any]: The analysis result

        Raises:
            RuntimeError: If all retry attempts fail
        """
        for attempt in range(max_retries):
            try:
                return self.ai_client.analyze_security(prompt)
            except Exception as e:
                if attempt == max_retries - 1:
                    raise RuntimeError(f"Failed to get AI analysis after {max_retries} attempts: {str(e)}")
                Config.logger.warning(f"Retry {attempt + 1}/{max_retries} failed: {str(e)}")
                continue

    def _chain_vulnerabilities(self, vulnerabilities: List[Vulnerability]) -> List[VulnerabilityChain]:
        """
        Identify chains of related vulnerabilities with improved detection logic

        Args:
            vulnerabilities: List of vulnerabilities to analyze

        Returns:
            List[VulnerabilityChain]: List of vulnerability chains
        """
        chains: List[VulnerabilityChain] = []
        visited: Set[str] = set()

        for vuln in vulnerabilities:
            if vuln.id in visited:
                continue

            # Find related vulnerabilities with improved relationship detection
            related_vulns = self._find_related_vulnerabilities(vuln, vulnerabilities)
            if len(related_vulns) > 1:
                chain = VulnerabilityChain(
                    vulnerabilities=related_vulns,
                    combined_severity=self._calculate_chain_severity(related_vulns),
                    attack_path=self._generate_attack_path(related_vulns),
                    likelihood=self._calculate_likelihood(related_vulns),
                    prerequisites=self._calculate_prerequisites(related_vulns),
                    mitigation_priority=self._calculate_mitigation_priority(related_vulns)
                )
                chains.append(chain)

            visited.update(v.id for v in related_vulns)

        return chains

    def _calculate_chain_severity(self, chain: List[Vulnerability]) -> VulnerabilitySeverity:
        """
        Calculate the combined severity of a vulnerability chain
        """
        # Define severity weights
        severity_weights = {
            VulnerabilitySeverity.CRITICAL: 5,
            VulnerabilitySeverity.HIGH: 4,
            VulnerabilitySeverity.MEDIUM: 3,
            VulnerabilitySeverity.LOW: 2,
            VulnerabilitySeverity.INFO: 1
        }

        # Calculate the maximum severity in the chain
        max_severity = max(severity_weights[v.severity] for v in chain)

        # Increase severity based on chain length
        chain_multiplier = 1 + (len(chain) - 1) * 0.2

        # Calculate the weighted severity
        weighted_severity = max_severity * chain_multiplier

        # Map back to VulnerabilitySeverity enum
        if weighted_severity >= 5:
            return VulnerabilitySeverity.CRITICAL
        elif weighted_severity >= 4:
            return VulnerabilitySeverity.HIGH
        elif weighted_severity >= 3:
            return VulnerabilitySeverity.MEDIUM
        elif weighted_severity >= 2:
            return VulnerabilitySeverity.LOW

        return VulnerabilitySeverity.INFO

    def analyze_repository(
        self,
        repo_url: str,
        branch: str = "main",
        scan_depth: int = 3
    ) -> VulnerabilityReport:
        """
        Analyze an entire repository for security vulnerabilities

        Args:
            repo_url: The URL of the repository to analyze
            branch: The branch to analyze (default: "main")
            scan_depth: The depth to scan the repository (default: 3)

        Returns:
            VulnerabilityReport: The vulnerability report
        """
        # Clone/fetch repository
        repo_path = self._fetch_repository(repo_url, branch)

        # Get all relevant files
        files_to_analyze = self._get_repository_files(repo_path, scan_depth)

        # Analyze each file
        all_vulnerabilities = []
        for file_path in files_to_analyze:
            with open(file_path, 'r') as f:
                content = f.read()
            report = self.analyze_code(content, str(file_path))
            all_vulnerabilities.extend(report.vulnerabilities)

        # Chain vulnerabilities across files
        chained_vulnerabilities = self._chain_vulnerabilities(all_vulnerabilities)

        return VulnerabilityReport(
            repository_url=repo_url,
            branch=branch,
            vulnerabilities=all_vulnerabilities,
            chained_vulnerabilities=chained_vulnerabilities,
            timestamp=datetime.now(IST)
        )

    def _generate_security_prompt(self, parsed_code: Dict[str, Any]) -> str:
        return (
            "You are a security analysis assistant. "
            "Analyze the following code and return a JSON object with 'vulnerabilities' and 'summary' sections. "
            "Each vulnerability must be a JSON object with ONLY these keys and types:\n"
            "{\n"
            "  \"type\": str,  # Must be a valid vulnerability type string\n"
            "  \"severity\": str,  # Must be one of: CRITICAL, HIGH, MEDIUM, LOW, INFO\n"
            "  \"location\": {\n"
            "    \"file_path\": str,\n"
            "    \"start_line\": int,\n"
            "    \"end_line\": int,\n"
            "    \"start_col\": int,\n"
            "    \"end_col\": int,\n"
            "    \"context\": str\n"
            "  },\n"
            "  \"description\": str,\n"
            "  \"impact\": str,\n"
            "  \"remediation\": str,\n"
            "  \"cwe_id\": str,\n"
            "  \"owasp_category\": str,\n"
            "  \"cvss_score\": float,\n"
            "  \"references\": list,  # List of strings (URLs or CVE IDs)\n"
            "  \"proof_of_concept\": str,\n"
            "  \"secure_code_example\": str\n"
            "}\n\n"
            "The summary section must contain:\n"
            "{\n"
            "  \"overall_risk\": str,  # Must be one of: CRITICAL, HIGH, MEDIUM, LOW, MINIMAL - based on highest severity found\n"
            "  \"most_critical_finding\": str,  # Specific description of the most severe vulnerability found, NOT 'N/A'\n"
            "  \"mitigation_priorities\": list  # List of 3-5 specific actionable mitigation steps\n"
            "}\n\n"
            "CRITICAL REQUIREMENTS:\n"
            "- If vulnerabilities are found, overall_risk must match the highest severity level found\n"
            "- If no vulnerabilities are found, overall_risk must be 'MINIMAL'\n"
            "- most_critical_finding must NEVER be 'N/A' - always provide a specific description\n"
            "- If vulnerabilities exist, describe the most severe one specifically\n"
            "- If no vulnerabilities exist, state 'No critical security vulnerabilities detected'\n"
            "- mitigation_priorities must contain specific, actionable steps relevant to the code\n"
            "- For missing vulnerability fields only, use \"N/A\". For summary fields, always provide meaningful content.\n\n"
            "Return only valid JSON. Do not use markdown, code fences, or extra text.\n\n"
            "Code to analyze:\n"
            f"{parsed_code['content']}\n"
        )

    def _process_ai_response(self, analysis_result: Dict[str, Any]) -> List[Vulnerability]:
        """
        Process and validate the AI analysis response into Vulnerability objects.

        Args:
            analysis_result: Raw analysis result from AI

        Returns:
            List[Vulnerability]: List of validated vulnerabilities
        """
        vulnerabilities = []
        unprocessed_types = set()

        for vuln_data in analysis_result.get('vulnerabilities', []):
            try:
                # Convert CVSS string to float score
                if isinstance(vuln_data.get('cvss_score'), str):
                    if vuln_data['cvss_score'].startswith('CVSS:'):
                        cvss_metrics = vuln_data['cvss_score'].split('/')
                        severity_metrics = [m for m in cvss_metrics if ':' in m and m[0] in 'CIA']

                        score = 0.0
                        for metric in severity_metrics:
                            if metric.endswith(':H'):
                                score += 3.3
                            elif metric.endswith(':M'):
                                score += 2.0
                            elif metric.endswith(':L'):
                                score += 1.0

                        vuln_data['cvss_score'] = min(10.0, score)
                    else:
                        vuln_data['cvss_score'] = 5.0

                # Map severity strings to VulnerabilitySeverity enum
                severity_mapping = {
                    'CRITICAL': VulnerabilitySeverity.CRITICAL,
                    'HIGH': VulnerabilitySeverity.HIGH,
                    'MEDIUM': VulnerabilitySeverity.MEDIUM,
                    'LOW': VulnerabilitySeverity.LOW,
                    'INFO': VulnerabilitySeverity.INFO,
                    # Add case-insensitive variations
                    'Critical': VulnerabilitySeverity.CRITICAL,
                    'High': VulnerabilitySeverity.HIGH,
                    'Medium': VulnerabilitySeverity.MEDIUM,
                    'Low': VulnerabilitySeverity.LOW,
                    'Info': VulnerabilitySeverity.INFO
                }

                # Convert severity string to enum value
                severity_str = vuln_data.get('severity', 'MEDIUM').upper()
                severity = severity_mapping.get(severity_str, VulnerabilitySeverity.MEDIUM)

                # Handle vulnerability type mapping
                vuln_type = vuln_data['type']
                if vuln_type not in ['INJECTION', 'SQL_INJECTION', 'OS_COMMAND_INJECTION', 'CODE_INJECTION', 
                                   'HTTP_METHOD_INJECTION', 'CROSS_SITE_SCRIPTING', 'CROSS_SITE_REQUEST_FORGERY_(CSRF)', 
                                   'PATH_TRAVERSAL', 'INSECURE_DESERIALIZATION', 'BROKEN_AUTHENTICATION', 
                                   'SENSITIVE_DATA_EXPOSURE', 'XML_EXTERNAL_ENTITY', 'BROKEN_ACCESS_CONTROL', 
                                   'SECURITY_MISCONFIGURATION', 'SECURE_RANDOMNESS', 'INSUFFICIENT_LOGGING', 
                                   'WEAK_CRYPTOGRAPHY', 'USING_COMPONENTS_WITH_KNOWN_VULNERABILITIES', 'BUFFER_OVERFLOW', 
                                   'FORMAT_STRING', 'INTEGER_OVERFLOW', 'RACE_CONDITION', 'HARDCODED_CREDENTIALS', 
                                   'EXPOSED_SENSITIVE_INFORMATION', 'EXPOSED_SECRET', 'FILE_INCLUSION', 
                                   'INSECURE_FILE_READ', 'EXPOSED_GITHUB_URL', 'IMPROPER_ERROR_HANDLING', 
                                   'DEPENDENCY_VULNERABILITY', 'INSECURE_IMPORTS', 'UNSAFE_PROPERTY_ACCESS', 
                                   'POTENTIAL_INSECURE_USE_OF_OPERATOR', 'TESTING_FLAGS_UNHANDLED', 
                                   'INSUFFICIENT_INPUT_VALIDATION', 'DENIAL_OF_SERVICE', 
                                   'REGULAR_EXPRESSION_DENIAL_OF_SERVICE', 'EXPOSED_FLASK_DEBUG', 
                                   'SERVER_SIDE_REQUEST_FORGERY_(SSRF)', 'ENVIRONMENT_VARIABLE_INJECTION', 
                                   'INSECURE_RANDOM_SEEDING', 'USE_OF_WEAK_HASHING_ALGORITHM', 'UNHANDLED_EXCEPTION', 
                                   'REMOTE_CODE_EXECUTION_(RCE)', 'INSECURE_DIRECT_OBJECT_REFERENCE_(IDOR)', 
                                   'MISSING_AUTHENTICATION', 'EXCESSIVE_DATA_EXPOSURE', 
                                   'INFORMATION_EXPOSURE_THROUGH_QUERY_STRING', 'FAILURE_TO_RESTRICT_URL_ACCESS', 
                                   'TYPE_COERCION_VULNERABILITY', 'ASSERTION_FAILURE_VULNERABILITY', 
                                   'PYTHONIC_TYPE_CHECK_VIOLATION', 'UNVALIDATED_REDIRECTS_AND_FORWARDED_REQUESTS', 
                                   'INSECURE_DATA_STORAGE', 'EXPOSED_SECURITY_HEADERS', 'EXPOSED_ADMIN_FUNCTIONALITIES', 
                                   'INSECURE_ENVIRONMENT_VARIABLE_USAGE', 'INSECURE_HTTP_HEADERS', 'INJECTION_FLAW', 
                                   'SECURE_COOKIE', 'INSECURE_CONFIGURATION_SETTING', 
                                   'INFORMATION_EXPOSURE_THROUGH_ERROR_MESSAGES', 'UNKNOWN']:
                    # Map common variations to standard types
                    type_mapping = {
                        'HARD_CODED_CREDENTIALS': 'HARDCODED_CREDENTIALS',
                        'HARDCODED_CREDENTIAL': 'HARDCODED_CREDENTIALS',
                        'WEAK_PASSWORD': 'BROKEN_AUTHENTICATION',
                        'WEAK_PASSWORDS': 'BROKEN_AUTHENTICATION',
                        'AUTH_BYPASS': 'BROKEN_AUTHENTICATION',
                        'INSECURE_CONFIGURATION': 'SECURITY_MISCONFIGURATION',
                        'MISCONFIGURATION': 'SECURITY_MISCONFIGURATION',
                        'XSS': 'CROSS_SITE_SCRIPTING',
                        'CROSS_SITE_SCRIPT': 'CROSS_SITE_SCRIPTING',
                        'SQL_INJECTION_VULNERABILITY': 'SQL_INJECTION',
                        'SQLI': 'SQL_INJECTION',
                        'RCE': 'REMOTE_CODE_EXECUTION',
                        'REMOTE_CODE_EXEC': 'REMOTE_CODE_EXECUTION',
                        'COMMAND_EXEC': 'OS_COMMAND_INJECTION',
                        'OS_COMMAND_EXEC': 'OS_COMMAND_INJECTION',
                        'PATH_TRAVERSAL_VULNERABILITY': 'PATH_TRAVERSAL',
                        'DIRECTORY_TRAVERSAL': 'PATH_TRAVERSAL',
                        'IDOR': 'INSECURE_DIRECT_OBJECT_REFERENCE',
                        'DIRECT_OBJECT_REFERENCE': 'INSECURE_DIRECT_OBJECT_REFERENCE',
                    }

                    original_type = vuln_data['type']
                    mapped_type = type_mapping.get(original_type)

                    if mapped_type is None:
                        Config.logger.warning(f"Unknown vulnerability type encountered: {original_type}")
                        vuln_type = original_type  
                        unprocessed_types.add(original_type)
                    else:
                        vuln_type = mapped_type
                        Config.logger.info(f"Mapped vulnerability type '{original_type}' to '{mapped_type.value}'")


                # Create CodeLocation object
                location_data = vuln_data.get('location', {})
                location = CodeLocation(
                    file_path=location_data.get('file_path', ''),
                    start_line=location_data.get('start_line', 0),
                    end_line=location_data.get('end_line', 0),
                    start_col=location_data.get('start_col', 0),
                    end_col=location_data.get('end_col', 0),
                    context=location_data.get('context', '')
                )

                # Create Vulnerability object with validated data
                vulnerability = Vulnerability(
                    type=vuln_type,
                    severity=severity, 
                    location=location,
                    description=vuln_data.get('description', ''),
                    impact=vuln_data.get('impact', ''),
                    remediation=vuln_data.get('remediation', ''),
                    cwe_id=vuln_data.get('cwe_id', ''),
                    owasp_category=vuln_data.get('owasp_category', ''),
                    cvss_score=float(vuln_data.get('cvss_score', 5.0)),
                    references=vuln_data.get('references', []),
                    proof_of_concept=vuln_data.get('proof_of_concept', ''),
                    secure_code_example=vuln_data.get('secure_code_example', ''),
                    review_status="Not_Started",
                    comment=""
                )

                vulnerabilities.append(vulnerability)

            except Exception as e:
                Config.logger.error(f"Error processing vulnerability: {vuln_data}. Error: {str(e)}")
                continue

        # Log summary of unprocessed types at the end
        if unprocessed_types:
            Config.logger.warning(
                "Summary of unprocessed vulnerability types:\n" +
                "\n".join(f"- {t}" for t in sorted(unprocessed_types))
            )

        return vulnerabilities

    def _find_related_vulnerabilities(
        self,
        source_vuln: Vulnerability,
        all_vulns: List[Vulnerability]
    ) -> List[Vulnerability]:
        """
        Find vulnerabilities that could be chained together with improved detection logic.

        Args:
            source_vuln: The source vulnerability
            all_vulns: A list of all vulnerabilities

        Returns:
            List[Vulnerability]: A list of related vulnerabilities
        """
        related = [source_vuln]

        for vuln in all_vulns:
            if vuln.id != source_vuln.id:
                if self._are_vulnerabilities_related(source_vuln, vuln):
                    related.append(vuln)

        # Sort related vulnerabilities by severity
        related.sort(
            key=lambda v: {
                VulnerabilitySeverity.CRITICAL: 0,
                VulnerabilitySeverity.HIGH: 1,
                VulnerabilitySeverity.MEDIUM: 2,
                VulnerabilitySeverity.LOW: 3,
                VulnerabilitySeverity.INFO: 4
            }[v.severity]
        )

        return related

    def _are_vulnerabilities_related(
        self,
        vuln1: Vulnerability,
        vuln2: Vulnerability
    ) -> bool:
        """
        Determine if two vulnerabilities could be chained together with improved detection logic.

        Args:
            vuln1: The first vulnerability
            vuln2: The second vulnerability

        Returns:
            bool: True if vulnerabilities are related, False otherwise
        """
        # Check if vulnerabilities are in the same file or connected files
        same_file = vuln1.location.file_path == vuln2.location.file_path
        connected_files = self._are_files_connected(vuln1.location.file_path, vuln2.location.file_path)

        # Check if vulnerabilities are in a known attack chain
        in_attack_chain = (
            vuln2.type in self.attack_chains.get(vuln1.type, []) or
            vuln1.type in self.attack_chains.get(vuln2.type, [])
        )

        # Check if vulnerabilities share common attack vectors or prerequisites
        common_prerequisites = any(
            prereq in self._calculate_prerequisites([vuln2])
            for prereq in self._calculate_prerequisites([vuln1])
        )

        # Check for code proximity if in same file
        code_proximity = False
        if same_file:
            line_distance = abs(vuln1.location.start_line - vuln2.location.start_line)
            code_proximity = line_distance <= 10  # Consider vulnerabilities within 10 lines as related

        # Check for data flow relationship
        data_flow_related = self._check_data_flow_relationship(vuln1, vuln2)

        # Check for common security context
        security_context_related = self._share_security_context(vuln1, vuln2)

        # Calculate relationship score based on multiple factors
        relationship_score = sum([
            2.0 if in_attack_chain else 0.0,
            1.0 if same_file else (0.5 if connected_files else 0.0),
            1.0 if common_prerequisites else 0.0,
            1.0 if code_proximity else 0.0,
            1.5 if data_flow_related else 0.0,
            1.0 if security_context_related else 0.0
        ])

        # Consider vulnerabilities related if they score above threshold
        RELATIONSHIP_THRESHOLD = 2.0
        return relationship_score >= RELATIONSHIP_THRESHOLD

    def _are_files_connected(self, file1: str, file2: str) -> bool:
        """
        Determine if two files are connected through imports or references.

        Args:
            file1: Path to first file
            file2: Path to second file

        Returns:
            bool: True if files are connected, False otherwise
        """
        # Check if files are in same directory
        same_directory = Path(file1).parent == Path(file2).parent

        # Check if one file imports the other
        imports_connected = False
        try:
            with open(file1, 'r') as f:
                content1 = f.read()
            with open(file2, 'r') as f:
                content2 = f.read()

            file1_name = Path(file1).stem
            file2_name = Path(file2).stem

            imports_connected = (
                file2_name in content1 or
                file1_name in content2
            )
        except Exception:
            pass

        return same_directory or imports_connected

    def _check_data_flow_relationship(self, vuln1: Vulnerability, vuln2: Vulnerability) -> bool:
        """
        Check if vulnerabilities are related through data flow.

        Args:
            vuln1: First vulnerability
            vuln2: Second vulnerability

        Returns:
            bool: True if vulnerabilities are related through data flow
        """
        # Check if vulnerabilities involve similar data patterns
        data_patterns = {
            'user_input': ['input', 'request', 'param', 'query', 'form'],
            'file_operations': ['file', 'path', 'directory', 'read', 'write'],
            'database': ['sql', 'query', 'db', 'database'],
            'authentication': ['auth', 'login', 'password', 'credential'],
            'session': ['session', 'token', 'cookie']
        }

        def get_data_categories(vuln: Vulnerability) -> Set[str]:
            categories = set()
            text = f"{vuln.description} {vuln.impact}".lower()
            for category, patterns in data_patterns.items():
                if any(pattern in text for pattern in patterns):
                    categories.add(category)
            return categories

        vuln1_categories = get_data_categories(vuln1)
        vuln2_categories = get_data_categories(vuln2)

        return bool(vuln1_categories & vuln2_categories)

    def _share_security_context(self, vuln1: Vulnerability, vuln2: Vulnerability) -> bool:
        """
        Check if vulnerabilities share a common security context.

        Args:
            vuln1: First vulnerability
            vuln2: Second vulnerability

        Returns:
            bool: True if vulnerabilities share security context
        """
        # Define security contexts
        security_contexts = {
            'authentication': {
                'BROKEN_AUTHENTICATION',
                'HARDCODED_CREDENTIALS',
                'SENSITIVE_DATA_EXPOSURE'
            },
            'injection': {
                'SQL_INJECTION',
                'OS_COMMAND_INJECTION',
                'CODE_INJECTION'
            },
            'access_control': {
                'BROKEN_ACCESS_CONTROL',
                'INSECURE_DIRECT_OBJECT_REFERENCE_(IDOR)',
                'CROSS_SITE_REQUEST_FORGERY_(CSRF)'
            },
            'data_exposure': {
                'SENSITIVE_DATA_EXPOSURE',
                'INFORMATION_EXPOSURE_THROUGH_QUERY_STRING',
                'EXPOSED_SENSITIVE_INFORMATION'
            }
        }

        # Check if vulnerabilities belong to the same security context
        for context_types in security_contexts.values():
            if vuln1.type in context_types and vuln2.type in context_types:
                return True

        return False

    def _generate_attack_path(self, chain: List[Vulnerability]) -> str:
        """
        Generate a detailed description of the attack path based on the vulnerabilities in the chain.

        Args:
            chain: List of vulnerabilities in the chain

        Returns:
            str: A detailed description of the potential attack path
        """
        if not chain:
            return "No attack path identified"

        # Sort vulnerabilities by severity to prioritize critical/high severity entries
        sorted_chain = sorted(
            chain,
            key=lambda v: {
                VulnerabilitySeverity.CRITICAL: 0,
                VulnerabilitySeverity.HIGH: 1,
                VulnerabilitySeverity.MEDIUM: 2,
                VulnerabilitySeverity.LOW: 3,
                VulnerabilitySeverity.INFO: 4
            }[v.severity]
        )

        # Build the attack path description
        path_steps = []

        for i, vuln in enumerate(sorted_chain, 1):
            # Format the location for better readability
            location = f"{vuln.location.file_path}:{vuln.location.start_line}"
            if vuln.location.end_line != vuln.location.start_line:
                location += f"-{vuln.location.end_line}"

            # Create a detailed step description
            step = (
                f"Step {i}: {vuln.type} ({vuln.severity.value})\n"
                f"   Location: {location}\n"
                f"   Attack Vector: {vuln.description.split('.')[0]}\n"
                f"   Potential Impact: {vuln.impact.split('.')[0]}"
            )
            path_steps.append(step)

            # Add connection description between steps
            if i < len(sorted_chain):
                next_vuln = sorted_chain[i]
                if self._are_vulnerabilities_related(vuln, next_vuln):
                    path_steps.append(
                        f"   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step"
                    )
                else:
                    path_steps.append(
                        f"   ↓ Parallel Attack: This vulnerability can be exploited independently"
                    )

        # Add overall chain severity and prerequisites
        chain_severity = self._calculate_chain_severity(sorted_chain)
        prerequisites = self._calculate_prerequisites(sorted_chain)

        header = (
            f"Attack Chain Severity: {chain_severity.value}\n"
            f"Prerequisites: {', '.join(prerequisites)}\n"
            f"Attack Path Analysis:\n"
        )

        return header + "\n".join(path_steps)

    def _calculate_likelihood(self, chain: List[Vulnerability]) -> float:
        """
        Calculate the likelihood of a successful attack based on the vulnerabilities in the chain.

        Args:
            chain: List of vulnerabilities in the chain

        Returns:
            float: A value representing the likelihood of a successful attack (0.0 to 1.0)
        """
        if not chain:
            return 0.0

        # Base weights for different factors
        severity_weights = {
            VulnerabilitySeverity.CRITICAL: 1.0,
            VulnerabilitySeverity.HIGH: 0.8,
            VulnerabilitySeverity.MEDIUM: 0.6,
            VulnerabilitySeverity.LOW: 0.4,
            VulnerabilitySeverity.INFO: 0.2
        }

        # Calculate base likelihood from severity
        base_likelihood = sum(severity_weights[v.severity] for v in chain) / len(chain)

        # Adjust based on prerequisites complexity
        prereqs = self._calculate_prerequisites(chain)
        prereq_complexity = len(prereqs) * 0.1  # More prerequisites reduce likelihood

        # Adjust based on chain complexity
        chain_complexity = 1.0
        if len(chain) > 1:
            # Longer chains are harder to exploit
            chain_complexity = 1.0 - (len(chain) - 1) * 0.1

            # Check for related vulnerabilities which might make exploitation easier
            related_pairs = sum(
                1 for i, v1 in enumerate(chain[:-1])
                for v2 in chain[i+1:]
                if self._are_vulnerabilities_related(v1, v2)
            )
            if related_pairs:
                chain_complexity += related_pairs * 0.05  # Related vulns increase likelihood

        # Additional factors that affect likelihood
        factors = {
            'has_public_exploit': 1.2,  # Increase if public exploits exist
            'requires_authentication': 0.7,  # Decrease if auth required
            'requires_user_interaction': 0.8,  # Decrease if user interaction needed
            'network_accessible': 1.1  # Increase if remotely exploitable
        }

        # Apply relevant factors based on vulnerability types
        factor_multiplier = 1.0
        for vuln in chain:
            if 'CVE' in vuln.references:  # Has public exploit
                factor_multiplier *= factors['has_public_exploit']
            if 'authentication' in vuln.description.lower():
                factor_multiplier *= factors['requires_authentication']
            if 'user interaction' in vuln.description.lower():
                factor_multiplier *= factors['requires_user_interaction']
            if 'remote' in vuln.description.lower():
                factor_multiplier *= factors['network_accessible']

        # Calculate final likelihood
        likelihood = (
            base_likelihood *
            max(0.1, chain_complexity) *
            max(0.1, 1.0 - prereq_complexity) *
            factor_multiplier
        )

        # Ensure result is between 0 and 1
        return round(min(1.0, max(0.0, likelihood)), 4)

    def _calculate_prerequisites(self, chain) -> List[str]:
        """
        Determine the prerequisites for exploiting the vulnerabilities in the chain.

        Args:
            chain: List of vulnerabilities in the chain

        Returns:
            List[str]: A list of prerequisites needed to exploit the vulnerabilities
        """
        if not chain:
            return ["None"]

        prerequisites = set()

        # Common prerequisite patterns to check for
        auth_patterns = ['authentication', 'login', 'credentials', 'session']
        access_patterns = ['local access', 'physical access', 'network access', 'admin access']
        user_patterns = ['user interaction', 'user input', 'user-supplied']
        config_patterns = ['configuration', 'settings', 'environment']

        for vuln in chain:
            # Check vulnerability type specific prerequisites
            type_prereqs = {
                'SQL_INJECTION': ['Database access', 'Input injection point'],
                'CROSS_SITE_SCRIPTING': ['Active user session', 'Input reflection point'],
                'CROSS_SITE_REQUEST_FORGERY_(CSRF)': ['Active user session', 'Predictable form structure'],
                'PATH_TRAVERSAL': ['File system access', 'Directory traversal point'],
                'OS_COMMAND_INJECTION': ['Command execution context', 'Input injection point'],
                'INSECURE_DESERIALIZATION': ['Serialized data input', 'Custom class definitions']
            }

            # Add type-specific prerequisites
            if vuln.type in type_prereqs:
                prerequisites.update(type_prereqs[vuln.type])

            # Analyze description and impact for additional prerequisites
            desc_lower = vuln.description.lower()
            impact_lower = vuln.impact.lower()

            # Check for authentication requirements
            if any(pattern in desc_lower for pattern in auth_patterns):
                prerequisites.add('Valid authentication credentials')

            # Check for access requirements
            if any(pattern in desc_lower for pattern in access_patterns):
                if 'local' in desc_lower:
                    prerequisites.add('Local system access')
                if 'physical' in desc_lower:
                    prerequisites.add('Physical device access')
                if 'network' in desc_lower:
                    prerequisites.add('Network connectivity')
                if 'admin' in desc_lower:
                    prerequisites.add('Administrative privileges')

            # Check for user interaction requirements
            if any(pattern in desc_lower for pattern in user_patterns):
                prerequisites.add('User interaction')

            # Check for configuration requirements
            if any(pattern in desc_lower for pattern in config_patterns):
                if 'debug' in desc_lower:
                    prerequisites.add('Debug mode enabled')
                if 'environment' in desc_lower:
                    prerequisites.add('Specific environment configuration')

            # Check CVSS metrics if available
            if hasattr(vuln, 'cvss_score') and vuln.cvss_score:
                if vuln.cvss_score >= 7.0:
                    prerequisites.add('No special access required (High severity)')
                elif 'network' in desc_lower:
                    prerequisites.add('Network access')

            # Add specific technical prerequisites based on vulnerability details
            if 'bypass' in impact_lower:
                prerequisites.add('Knowledge of security mechanism')
            if 'memory' in impact_lower:
                prerequisites.add('Memory manipulation capability')
            if 'race condition' in desc_lower:
                prerequisites.add('Ability to perform concurrent requests')

        # Sort prerequisites for consistent output
        return sorted(list(prerequisites))

    def _calculate_mitigation_priority(self, chain: List[Vulnerability]) -> int:
        """
        Calculate the priority for mitigating the vulnerabilities in the chain.

        Args:
            chain: List of vulnerabilities in the chain

        Returns:
            int: A priority level for mitigation (1 = highest priority, higher numbers = lower priority)
        """
        # Mapping of severity levels to numeric values
        severity_to_value = {
            VulnerabilitySeverity.CRITICAL: 1,
            VulnerabilitySeverity.HIGH: 2,
            VulnerabilitySeverity.MEDIUM: 3,
            VulnerabilitySeverity.LOW: 4,
            VulnerabilitySeverity.INFO: 5
        }

        if not chain:
            return 5  # Default low priority if no vulnerabilities

        return max(severity_to_value[vuln.severity] for vuln in chain)  # Assuming lower severity value means higher priority

  
    def _get_repository_files(self, repo_path: str, scan_depth: int) -> List[str]:
        """
        Get all relevant files from the repository up to a specified scan depth.

        Args:
            repo_path: The local path to the repository
            scan_depth: The depth to scan the repository

        Returns:
            List[str]: A list of file paths to analyze
        """
        relevant_files = []
        for root, dirs, files in os.walk(repo_path):
            # Calculate the current depth
            current_depth = root.count(os.sep) - repo_path.count(os.sep)
            if current_depth < scan_depth:
                for file in files:
                    file_path = os.path.join(root, file)
                    # Add logic to filter files if needed (e.g., only .py files)
                    if file.endswith('.py'):  # Example: only analyze Python files
                        relevant_files.append(file_path)

        return relevant_files