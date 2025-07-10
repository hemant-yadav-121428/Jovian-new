a = [
    {
        "filename": "index.js",
        "report": {
            "branch": null,
            "chained_vulnerabilities": [
                {
                    "attack_path": "Attack Chain Severity: CRITICAL\nPrerequisites: Active user session, Input reflection point, User interaction\nAttack Path Analysis:\nStep 1: HARDCODED_API_KEY (HIGH)\n   Location: N/A:10\n   Attack Vector: The API key for the OpenWeatherMap service is hardcoded in the JavaScript file, which can be easily extracted by anyone who has access to the client-side code\n   Potential Impact: An attacker could misuse the API key to make unauthorized requests to the OpenWeatherMap API, potentially leading to service abuse or financial loss\n   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step\nStep 2: INSECURE_DIRECT_OBJECT_REFERENCE (MEDIUM)\n   Location: N/A:70\n   Attack Vector: The code dynamically constructs a URL for country flags based on user-supplied data (country code) without proper validation or sanitization\n   Potential Impact: An attacker could manipulate the country code to construct malicious URLs or perform Server-Side Request Forgery (SSRF) attacks if the flag service is vulnerable\n   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step\nStep 3: CROSS_SITE_SCRIPTING (MEDIUM)\n   Location: N/A:71\n   Attack Vector: The code directly injects weather description data from an external API into the DOM without proper sanitization\n   Potential Impact: If the weather API is compromised or allows user-influenced input in weather descriptions, an attacker could inject malicious scripts that would execute in the context of the application\n   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step\nStep 4: SERVER_SIDE_REQUEST_FORGERY (MEDIUM)\n   Location: N/A:94\n   Attack Vector: The application makes server-side requests based on user-controlled input (city name) without proper validation\n   Potential Impact: While the impact is limited by the fixed API endpoint, this pattern could potentially be abused if the API has vulnerabilities or if the implementation changes",
                    "combined_severity": "CRITICAL",
                    "likelihood": 0.455,
                    "mitigation_priority": 3,
                    "prerequisites": [
                        "Active user session",
                        "Input reflection point",
                        "User interaction"
                    ],
                    "vulnerabilities": [
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-798",
                            "description": "The API key for the OpenWeatherMap service is hardcoded in the JavaScript file, which can be easily extracted by anyone who has access to the client-side code.",
                            "id": "9d66f329-3a14-48df-8815-2471d205c831",
                            "impact": "An attacker could misuse the API key to make unauthorized requests to the OpenWeatherMap API, potentially leading to service abuse or financial loss.",
                            "location": {
                                "context": "const API_KEY = \"***REMOVED***\";",
                                "end_col": 0,
                                "end_line": 10,
                                "file_path": "N/A",
                                "start_col": 0,
                                "start_line": 10
                            },
                            "owasp_category": "A04:2021 - Insecure Design",
                            "proof_of_concept": "Simply viewing the page source or inspecting the JavaScript file reveals the API key.",
                            "references": [
                                "https://owasp.org/www-community/vulnerabilities/Hardcoded_credentials"
                            ],
                            "remediation": "Move the API key to a server-side environment and make API calls through a backend service. If client-side access is necessary, consider using environment variables or a secure configuration service.",
                            "secure_code_example": "// Server-side code\napp.get('/weather', async (req, res) => {\n  const response = await fetch(`https://api.openweathermap.org/data/2.5/weather?lat=${lat}&lon=${lon}&appid=${process.env.API_KEY}&units=metric`);\n  const data = await response.json();\n  res.json(data);\n});",
                            "severity": "HIGH",
                            "type": "HARDCODED_API_KEY"
                        },
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-639",
                            "description": "The code dynamically constructs a URL for country flags based on user-supplied data (country code) without proper validation or sanitization.",
                            "id": "417cc572-c81c-4c08-9fcb-30e4e549b701",
                            "impact": "An attacker could manipulate the country code to construct malicious URLs or perform Server-Side Request Forgery (SSRF) attacks if the flag service is vulnerable.",
                            "location": {
                                "context": "countryIcon.src = `https://flagcdn.com/144x108/${weatherInfo?.sys?.country.toLowerCase()}.png`;",
                                "end_col": 0,
                                "end_line": 70,
                                "file_path": "N/A",
                                "start_col": 0,
                                "start_line": 70
                            },
                            "owasp_category": "A01:2021 - Broken Access Control",
                            "proof_of_concept": "Manipulate the weather API response to include a malicious country code that could lead to SSRF or other attacks.",
                            "references": [
                                "https://owasp.org/www-community/vulnerabilities/Insecure_Direct_Object_Reference"
                            ],
                            "remediation": "Validate the country code against a whitelist of known country codes before using it to construct the URL.",
                            "secure_code_example": "const validCountries = ['us', 'gb', 'fr', 'de', 'jp'];\nif (validCountries.includes(weatherInfo?.sys?.country.toLowerCase())) {\n  countryIcon.src = `https://flagcdn.com/144x108/${weatherInfo.sys.country.toLowerCase()}.png`;\n} else {\n  countryIcon.src = 'default-flag.png';\n}",
                            "severity": "MEDIUM",
                            "type": "INSECURE_DIRECT_OBJECT_REFERENCE"
                        },
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-79",
                            "description": "The code directly injects weather description data from an external API into the DOM without proper sanitization.",
                            "id": "884196f8-0ee6-47e1-9493-8a774b616b80",
                            "impact": "If the weather API is compromised or allows user-influenced input in weather descriptions, an attacker could inject malicious scripts that would execute in the context of the application.",
                            "location": {
                                "context": "desc.innerText = weatherInfo?.weather?.[0]?.description;",
                                "end_col": 0,
                                "end_line": 71,
                                "file_path": "N/A",
                                "start_col": 0,
                                "start_line": 71
                            },
                            "owasp_category": "A03:2021 - Injection",
                            "proof_of_concept": "If the weather API allows user-influenced descriptions, an attacker could submit a description containing JavaScript code that would execute when displayed.",
                            "references": [
                                "https://owasp.org/www-community/attacks/xss/"
                            ],
                            "remediation": "Sanitize all dynamic content before injecting it into the DOM. Use textContent instead of innerText for non-HTML content.",
                            "secure_code_example": "desc.textContent = DOMPurify.sanitize(weatherInfo?.weather?.[0]?.description);",
                            "severity": "MEDIUM",
                            "type": "CROSS_SITE_SCRIPTING"
                        },
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-918",
                            "description": "The application makes server-side requests based on user-controlled input (city name) without proper validation.",
                            "id": "aa68984b-728d-4bbb-9958-6561d50c770a",
                            "impact": "While the impact is limited by the fixed API endpoint, this pattern could potentially be abused if the API has vulnerabilities or if the implementation changes.",
                            "location": {
                                "context": "const response = await fetch(`https://api.openweathermap.org/data/2.5/weather?q=${city}&appid=${API_KEY}&units=metric`);",
                                "end_col": 0,
                                "end_line": 94,
                                "file_path": "N/A",
                                "start_col": 0,
                                "start_line": 94
                            },
                            "owasp_category": "A10:2021 - Server-Side Request Forgery (SSRF)",
                            "proof_of_concept": "Injecting special characters or malicious payloads in the city parameter could potentially affect the API request.",
                            "references": [
                                "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"
                            ],
                            "remediation": "Validate and sanitize the city parameter before using it in the API request. Consider using a whitelist of allowed characters.",
                            "secure_code_example": "// Validate city name contains only allowed characters\nconst validCityRegex = /^[a-zA-Z\\s-]+$/;\nif (!validCityRegex.test(city)) {\n  throw new Error('Invalid city name');\n}",
                            "severity": "MEDIUM",
                            "type": "SERVER_SIDE_REQUEST_FORGERY"
                        }
                    ]
                }
            ],
            "file_name": "index.js",
            "repository_url": null,
            "summary": {
                "mitigation_priorities": [
                    "VULN_001",
                    "VULN_003",
                    "VULN_004",
                    "VULN_002",
                    "VULN_005"
                ],
                "most_critical_finding": "VULN_001 - Hardcoded API key exposes sensitive credentials in client-side code",
                "overall_risk": "HIGH",
                "risk_score": 30.8,
                "severity_counts": {
                    "CRITICAL": 0,
                    "HIGH": 1,
                    "INFO": 0,
                    "LOW": 0,
                    "MEDIUM": 4
                },
                "total_vulnerabilities": 5
            },
            "timestamp": {
                "$date": "2025-07-08T14:51:44.206Z"
            },
            "vulnerabilities": [
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-798",
                    "description": "The API key for the OpenWeatherMap service is hardcoded in the JavaScript file, which can be easily extracted by anyone who has access to the client-side code.",
                    "id": "9d66f329-3a14-48df-8815-2471d205c831",
                    "impact": "An attacker could misuse the API key to make unauthorized requests to the OpenWeatherMap API, potentially leading to service abuse or financial loss.",
                    "location": {
                        "context": "const API_KEY = \"***REMOVED***\";",
                        "end_col": 0,
                        "end_line": 10,
                        "file_path": "N/A",
                        "start_col": 0,
                        "start_line": 10
                    },
                    "owasp_category": "A04:2021 - Insecure Design",
                    "proof_of_concept": "Simply viewing the page source or inspecting the JavaScript file reveals the API key.",
                    "references": [
                        "https://owasp.org/www-community/vulnerabilities/Hardcoded_credentials"
                    ],
                    "remediation": "Move the API key to a server-side environment and make API calls through a backend service. If client-side access is necessary, consider using environment variables or a secure configuration service.",
                    "secure_code_example": "// Server-side code\napp.get('/weather', async (req, res) => {\n  const response = await fetch(`https://api.openweathermap.org/data/2.5/weather?lat=${lat}&lon=${lon}&appid=${process.env.API_KEY}&units=metric`);\n  const data = await response.json();\n  res.json(data);\n});",
                    "severity": "HIGH",
                    "type": "HARDCODED_API_KEY"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-639",
                    "description": "The code dynamically constructs a URL for country flags based on user-supplied data (country code) without proper validation or sanitization.",
                    "id": "417cc572-c81c-4c08-9fcb-30e4e549b701",
                    "impact": "An attacker could manipulate the country code to construct malicious URLs or perform Server-Side Request Forgery (SSRF) attacks if the flag service is vulnerable.",
                    "location": {
                        "context": "countryIcon.src = `https://flagcdn.com/144x108/${weatherInfo?.sys?.country.toLowerCase()}.png`;",
                        "end_col": 0,
                        "end_line": 70,
                        "file_path": "N/A",
                        "start_col": 0,
                        "start_line": 70
                    },
                    "owasp_category": "A01:2021 - Broken Access Control",
                    "proof_of_concept": "Manipulate the weather API response to include a malicious country code that could lead to SSRF or other attacks.",
                    "references": [
                        "https://owasp.org/www-community/vulnerabilities/Insecure_Direct_Object_Reference"
                    ],
                    "remediation": "Validate the country code against a whitelist of known country codes before using it to construct the URL.",
                    "secure_code_example": "const validCountries = ['us', 'gb', 'fr', 'de', 'jp'];\nif (validCountries.includes(weatherInfo?.sys?.country.toLowerCase())) {\n  countryIcon.src = `https://flagcdn.com/144x108/${weatherInfo.sys.country.toLowerCase()}.png`;\n} else {\n  countryIcon.src = 'default-flag.png';\n}",
                    "severity": "MEDIUM",
                    "type": "INSECURE_DIRECT_OBJECT_REFERENCE"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-79",
                    "description": "The code directly injects weather description data from an external API into the DOM without proper sanitization.",
                    "id": "884196f8-0ee6-47e1-9493-8a774b616b80",
                    "impact": "If the weather API is compromised or allows user-influenced input in weather descriptions, an attacker could inject malicious scripts that would execute in the context of the application.",
                    "location": {
                        "context": "desc.innerText = weatherInfo?.weather?.[0]?.description;",
                        "end_col": 0,
                        "end_line": 71,
                        "file_path": "N/A",
                        "start_col": 0,
                        "start_line": 71
                    },
                    "owasp_category": "A03:2021 - Injection",
                    "proof_of_concept": "If the weather API allows user-influenced descriptions, an attacker could submit a description containing JavaScript code that would execute when displayed.",
                    "references": [
                        "https://owasp.org/www-community/attacks/xss/"
                    ],
                    "remediation": "Sanitize all dynamic content before injecting it into the DOM. Use textContent instead of innerText for non-HTML content.",
                    "secure_code_example": "desc.textContent = DOMPurify.sanitize(weatherInfo?.weather?.[0]?.description);",
                    "severity": "MEDIUM",
                    "type": "CROSS_SITE_SCRIPTING"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-312",
                    "description": "Sensitive user location data is stored in sessionStorage, which is accessible by any JavaScript running in the same origin.",
                    "id": "08e52952-c7c1-4b56-b188-9282462f6799",
                    "impact": "If the application is vulnerable to XSS, an attacker could steal the user's precise location coordinates.",
                    "location": {
                        "context": "sessionStorage.setItem(\"user-coordinates\", JSON.stringify(userCoordinates));",
                        "end_col": 0,
                        "end_line": 56,
                        "file_path": "N/A",
                        "start_col": 0,
                        "start_line": 56
                    },
                    "owasp_category": "A02:2021 - Cryptographic Failures",
                    "proof_of_concept": "An XSS vulnerability could be used to exfiltrate the coordinates from sessionStorage.",
                    "references": [
                        "https://owasp.org/www-community/vulnerabilities/Insecure_Storage_of_Sensitive_Data"
                    ],
                    "remediation": "Consider whether storing precise coordinates is necessary. If required, encrypt the data before storage or use more secure storage mechanisms.",
                    "secure_code_example": "// Only store coordinates if absolutely necessary\n// Consider using more secure storage or requesting permission each time",
                    "severity": "MEDIUM",
                    "type": "INSECURE_DATA_STORAGE"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-918",
                    "description": "The application makes server-side requests based on user-controlled input (city name) without proper validation.",
                    "id": "aa68984b-728d-4bbb-9958-6561d50c770a",
                    "impact": "While the impact is limited by the fixed API endpoint, this pattern could potentially be abused if the API has vulnerabilities or if the implementation changes.",
                    "location": {
                        "context": "const response = await fetch(`https://api.openweathermap.org/data/2.5/weather?q=${city}&appid=${API_KEY}&units=metric`);",
                        "end_col": 0,
                        "end_line": 94,
                        "file_path": "N/A",
                        "start_col": 0,
                        "start_line": 94
                    },
                    "owasp_category": "A10:2021 - Server-Side Request Forgery (SSRF)",
                    "proof_of_concept": "Injecting special characters or malicious payloads in the city parameter could potentially affect the API request.",
                    "references": [
                        "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"
                    ],
                    "remediation": "Validate and sanitize the city parameter before using it in the API request. Consider using a whitelist of allowed characters.",
                    "secure_code_example": "// Validate city name contains only allowed characters\nconst validCityRegex = /^[a-zA-Z\\s-]+$/;\nif (!validCityRegex.test(city)) {\n  throw new Error('Invalid city name');\n}",
                    "severity": "MEDIUM",
                    "type": "SERVER_SIDE_REQUEST_FORGERY"
                }
            ]
        }
    },
    {
        "filename": "index.html",
        "report": {
            "branch": null,
            "chained_vulnerabilities": [
                {
                    "attack_path": "Attack Chain Severity: HIGH\nPrerequisites: Active user session, Input reflection point, User interaction\nAttack Path Analysis:\nStep 1: CROSS_SITE_SCRIPTING (HIGH)\n   Location: index.html:27\n   Attack Vector: The input field for city search is vulnerable to Cross-Site Scripting (XSS) as user input is not sanitized before being rendered in the DOM\n   Potential Impact: An attacker could inject malicious JavaScript code that would be executed in the context of the user's browser session\n   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step\nStep 2: INSECURE_RESOURCE_LOADING (MEDIUM)\n   Location: index.html:10\n   Attack Vector: External resources are loaded without integrity checks or Subresource Integrity (SRI) hashes\n   Potential Impact: An attacker could modify the stylesheet to perform CSS injection attacks or load malicious content",
                    "combined_severity": "HIGH",
                    "likelihood": 0.4655,
                    "mitigation_priority": 3,
                    "prerequisites": [
                        "Active user session",
                        "Input reflection point",
                        "User interaction"
                    ],
                    "vulnerabilities": [
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-79",
                            "description": "The input field for city search is vulnerable to Cross-Site Scripting (XSS) as user input is not sanitized before being rendered in the DOM.",
                            "id": "d582475e-f49d-4e67-b6aa-785c3b678bb1",
                            "impact": "An attacker could inject malicious JavaScript code that would be executed in the context of the user's browser session.",
                            "location": {
                                "context": "<input placeholder=\"Search for City...\" data-searchInput>",
                                "end_col": 49,
                                "end_line": 27,
                                "file_path": "index.html",
                                "start_col": 17,
                                "start_line": 27
                            },
                            "owasp_category": "A03:2021 - Injection",
                            "proof_of_concept": "Enter <script>alert('XSS')</script> in the city search field",
                            "references": [
                                "https://owasp.org/www-community/attacks/xss/"
                            ],
                            "remediation": "Implement proper input sanitization and output encoding for all user-supplied data before rendering it in the DOM.",
                            "secure_code_example": "<input placeholder=\"Search for City...\" data-searchInput oninput=\"sanitizeInput(this.value)\">",
                            "severity": "HIGH",
                            "type": "CROSS_SITE_SCRIPTING"
                        },
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-829",
                            "description": "External resources are loaded without integrity checks or Subresource Integrity (SRI) hashes.",
                            "id": "2375599f-1287-44b3-80a1-8836ffaba0eb",
                            "impact": "An attacker could modify the stylesheet to perform CSS injection attacks or load malicious content.",
                            "location": {
                                "context": "<link rel=\"stylesheet\" href=\"styles.css\">",
                                "end_col": 41,
                                "end_line": 10,
                                "file_path": "index.html",
                                "start_col": 5,
                                "start_line": 10
                            },
                            "owasp_category": "A08:2021 - Software and Data Integrity Failures",
                            "proof_of_concept": "N/A",
                            "references": [
                                "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
                            ],
                            "remediation": "Use Subresource Integrity (SRI) hashes for all external resources.",
                            "secure_code_example": "<link rel=\"stylesheet\" href=\"styles.css\" integrity=\"sha384-...\" crossorigin=\"anonymous\">",
                            "severity": "MEDIUM",
                            "type": "INSECURE_RESOURCE_LOADING"
                        }
                    ]
                },
                {
                    "attack_path": "Attack Chain Severity: MEDIUM\nPrerequisites: \nAttack Path Analysis:\nStep 1: MISSING_CONTENT_SECURITY_POLICY (MEDIUM)\n   Location: index.html:1\n   Attack Vector: No Content Security Policy (CSP) header is implemented, leaving the application vulnerable to various injection attacks\n   Potential Impact: Without CSP, the application is more susceptible to XSS, clickjacking, and other code injection attacks\n   ↓ Chain Effect: This vulnerability could facilitate or amplify the next attack step\nStep 2: INSECURE_RESOURCE_LOADING (MEDIUM)\n   Location: index.html:10\n   Attack Vector: External resources are loaded without integrity checks or Subresource Integrity (SRI) hashes\n   Potential Impact: An attacker could modify the stylesheet to perform CSS injection attacks or load malicious content",
                    "combined_severity": "MEDIUM",
                    "likelihood": 0.57,
                    "mitigation_priority": 3,
                    "prerequisites": [],
                    "vulnerabilities": [
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-16",
                            "description": "No Content Security Policy (CSP) header is implemented, leaving the application vulnerable to various injection attacks.",
                            "id": "0ab0b036-a5d2-4b38-bdc0-1b40cf06b807",
                            "impact": "Without CSP, the application is more susceptible to XSS, clickjacking, and other code injection attacks.",
                            "location": {
                                "context": "<!DOCTYPE html>",
                                "end_col": 15,
                                "end_line": 1,
                                "file_path": "index.html",
                                "start_col": 1,
                                "start_line": 1
                            },
                            "owasp_category": "A05:2021 - Security Misconfiguration",
                            "proof_of_concept": "N/A",
                            "references": [
                                "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"
                            ],
                            "remediation": "Implement a strict Content Security Policy header.",
                            "secure_code_example": "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\">",
                            "severity": "MEDIUM",
                            "type": "MISSING_CONTENT_SECURITY_POLICY"
                        },
                        {
                            "cvss_score": 5,
                            "cwe_id": "CWE-829",
                            "description": "External resources are loaded without integrity checks or Subresource Integrity (SRI) hashes.",
                            "id": "2375599f-1287-44b3-80a1-8836ffaba0eb",
                            "impact": "An attacker could modify the stylesheet to perform CSS injection attacks or load malicious content.",
                            "location": {
                                "context": "<link rel=\"stylesheet\" href=\"styles.css\">",
                                "end_col": 41,
                                "end_line": 10,
                                "file_path": "index.html",
                                "start_col": 5,
                                "start_line": 10
                            },
                            "owasp_category": "A08:2021 - Software and Data Integrity Failures",
                            "proof_of_concept": "N/A",
                            "references": [
                                "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
                            ],
                            "remediation": "Use Subresource Integrity (SRI) hashes for all external resources.",
                            "secure_code_example": "<link rel=\"stylesheet\" href=\"styles.css\" integrity=\"sha384-...\" crossorigin=\"anonymous\">",
                            "severity": "MEDIUM",
                            "type": "INSECURE_RESOURCE_LOADING"
                        }
                    ]
                }
            ],
            "file_name": "index.html",
            "repository_url": null,
            "summary": {
                "mitigation_priorities": [
                    "VULN_001",
                    "VULN_003",
                    "VULN_002"
                ],
                "most_critical_finding": "VULN_001 - Cross-Site Scripting vulnerability in city search input",
                "overall_risk": "HIGH",
                "risk_score": 21.6,
                "severity_counts": {
                    "CRITICAL": 0,
                    "HIGH": 1,
                    "INFO": 0,
                    "LOW": 0,
                    "MEDIUM": 2
                },
                "total_vulnerabilities": 3
            },
            "timestamp": {
                "$date": "2025-07-08T14:52:50.740Z"
            },
            "vulnerabilities": [
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-79",
                    "description": "The input field for city search is vulnerable to Cross-Site Scripting (XSS) as user input is not sanitized before being rendered in the DOM.",
                    "id": "d582475e-f49d-4e67-b6aa-785c3b678bb1",
                    "impact": "An attacker could inject malicious JavaScript code that would be executed in the context of the user's browser session.",
                    "location": {
                        "context": "<input placeholder=\"Search for City...\" data-searchInput>",
                        "end_col": 49,
                        "end_line": 27,
                        "file_path": "index.html",
                        "start_col": 17,
                        "start_line": 27
                    },
                    "owasp_category": "A03:2021 - Injection",
                    "proof_of_concept": "Enter <script>alert('XSS')</script> in the city search field",
                    "references": [
                        "https://owasp.org/www-community/attacks/xss/"
                    ],
                    "remediation": "Implement proper input sanitization and output encoding for all user-supplied data before rendering it in the DOM.",
                    "secure_code_example": "<input placeholder=\"Search for City...\" data-searchInput oninput=\"sanitizeInput(this.value)\">",
                    "severity": "HIGH",
                    "type": "CROSS_SITE_SCRIPTING"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-829",
                    "description": "External resources are loaded without integrity checks or Subresource Integrity (SRI) hashes.",
                    "id": "2375599f-1287-44b3-80a1-8836ffaba0eb",
                    "impact": "An attacker could modify the stylesheet to perform CSS injection attacks or load malicious content.",
                    "location": {
                        "context": "<link rel=\"stylesheet\" href=\"styles.css\">",
                        "end_col": 41,
                        "end_line": 10,
                        "file_path": "index.html",
                        "start_col": 5,
                        "start_line": 10
                    },
                    "owasp_category": "A08:2021 - Software and Data Integrity Failures",
                    "proof_of_concept": "N/A",
                    "references": [
                        "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity"
                    ],
                    "remediation": "Use Subresource Integrity (SRI) hashes for all external resources.",
                    "secure_code_example": "<link rel=\"stylesheet\" href=\"styles.css\" integrity=\"sha384-...\" crossorigin=\"anonymous\">",
                    "severity": "MEDIUM",
                    "type": "INSECURE_RESOURCE_LOADING"
                },
                {
                    "cvss_score": 5,
                    "cwe_id": "CWE-16",
                    "description": "No Content Security Policy (CSP) header is implemented, leaving the application vulnerable to various injection attacks.",
                    "id": "0ab0b036-a5d2-4b38-bdc0-1b40cf06b807",
                    "impact": "Without CSP, the application is more susceptible to XSS, clickjacking, and other code injection attacks.",
                    "location": {
                        "context": "<!DOCTYPE html>",
                        "end_col": 15,
                        "end_line": 1,
                        "file_path": "index.html",
                        "start_col": 1,
                        "start_line": 1
                    },
                    "owasp_category": "A05:2021 - Security Misconfiguration",
                    "proof_of_concept": "N/A",
                    "references": [
                        "https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP"
                    ],
                    "remediation": "Implement a strict Content Security Policy header.",
                    "secure_code_example": "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'self'\">",
                    "severity": "MEDIUM",
                    "type": "MISSING_CONTENT_SECURITY_POLICY"
                }
            ]
        }
    }
]
/*
summary={
File:
Scan Time:
Risk Score:
Total Vulnerabilities:
Severity Counts: CRITICAL: , HIGH: , MEDIUM: , LOW: , INFO:
}

vunl={
type,

}

*/




for (const i of a) {


    // Print the summary of the report
    console.log("Risk Score:", i.report.summary.risk_score);
    console.log("Total Vulnerabilities:", i.report.summary.total_vulnerabilities);
    console.log("Severity Counts: CRITICAL:", i.report.summary.severity_counts.CRITICAL);
    console.log("Severity Counts: HIGH:", i.report.summary.severity_counts.HIGH);
    console.log("Severity Counts: MEDIUM:", i.report.summary.severity_counts.MEDIUM);
    console.log("Severity Counts: LOW:", i.report.summary.severity_counts.LOW);
    console.log("Severity Counts: INFO:", i.report.summary.severity_counts.INFO);
    console.log("Most Critical Finding:", i.report.summary.most_critical_finding);
    console.log("Overall Risk:", i.report.summary.overall_risk);
    console.log("Scan Time:", i.report.timestamp.$date);

    // // Print the vulnerabilities
    // for (const vuln of i.report.vulnerabilities) {
    //     console.log("Vulnerability ID:", vuln.id);
    //     console.log("Type:", vuln.type);
    //     console.log("CVSS Score:", vuln.cvss_score);
    //     console.log("Severity:", vuln.severity);
    //     console.log("Description:", vuln.description);
    //     console.log("Impact:", vuln.impact);
    //     console.log("Remediation:", vuln.remediation);

    //     // Modal
    //     console.log("File Path:", vuln.location.file_path);
    //     console.log("Start Line:", vuln.location.start_line);
    //     console.log("End Line:", vuln.location.end_line);
    //     console.log("OWASP Category:", vuln.owasp_category);
    //     console.log("Proof of Concept:", vuln.proof_of_concept);
    //     console.log("Location:", vuln.location.context);
    //     for (const ref of vuln.references) {
    //         console.log("Reference:", ref);
    //     }
    //     console.log("Secure Code Example:", vuln.secure_code_example);
    //     console.log("-----------------------------");
    // }

    // Print the chained vulnerabilities
    // for (const chain of i.report.chained_vulnerabilities) {
    //     console.log("Attack Path Analysis:", chain.attack_path);
    //         console.log("Attack Path Severity:", chain.combined_severity);
    //         console.log("Likelihood:", chain.likelihood);
    //         console.log("Mitigation Priority:", chain.mitigation_priority);

    //     for (const vuln of chain.vulnerabilities) {
    //         console.log("  Type:", vuln.type);
    //         console.log("  Severity:", vuln.severity);
    //         console.log("  Description:", vuln.description);
    //         console.log("  OWASP Category:", vuln.owasp_category);
    //         console.log("-----------------------------");
    //     }
    // }   

}