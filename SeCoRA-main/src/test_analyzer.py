import asyncio
import json
from pathlib import Path

from analyzer.code_analyzer import CodeAnalyzer


async def main():
    # Initialize the analyzer
    analyzer = CodeAnalyzer()

    # Read the vulnerable application code
    vuln_app_path = Path('D:\\Project\\Jovian Project\\SeCoRA-main\\examples\\vulnerable_app.py')
    with open(vuln_app_path, 'r') as f:
        content = f.read()

    print("Starting security analysis...")

    # Analyze the code
    report = analyzer.analyze_code(content, str(vuln_app_path))

    # Calculate summary statistics
    if hasattr(report, "calculate_summary"):
        report.calculate_summary()
    if hasattr(report, "calculate_risk_score"):
        report.calculate_risk_score()

    # Print the results
    print("\nVulnerability Report:")
    print("=" * 80)
    print(f"File analyzed: {vuln_app_path}")

    # Safely print summary
    summary = getattr(report, "summary", None)
    if summary:
        total = getattr(summary, "total", None)
        if total is not None:
            print(f"Total vulnerabilities found: {total}")
        else:
            print("Total vulnerabilities found: N/A")
        risk_score = getattr(report, "risk_score", None)
        if risk_score is not None:
            print(f"Risk score: {risk_score:.2f}")
        else:
            print("Risk score: N/A")
        print("\nVulnerability distribution:")
        for severity in ['critical', 'high', 'medium', 'low', 'info']:
            count = getattr(summary, severity, None)
            if count is not None:
                print(f"  {severity}: {count}")
    else:
        print("No summary available.")

    # Print detailed vulnerabilities
    vulnerabilities = getattr(report, "vulnerabilities", [])
    if vulnerabilities:
        print("\nDetailed vulnerabilities:")
        print("=" * 80)
        for vuln in vulnerabilities:
            print(f"\nType: {getattr(vuln, 'type', 'N/A')}")
            print(f"Severity: {getattr(vuln, 'severity', 'N/A')}")
            location = getattr(vuln, "location", None)
            if location:
                file_path = getattr(location, "file_path", "N/A")
                start_line = getattr(location, "start_line", "N/A")
                print(f"Location: {file_path}:{start_line}")
            else:
                print("Location: N/A")
            print(f"Description: {getattr(vuln, 'description', 'N/A')}")
            print(f"Impact: {getattr(vuln, 'impact', 'N/A')}")
            print(f"Remediation: {getattr(vuln, 'remediation', 'N/A')}")
            print("-" * 40)
    else:
        print("No vulnerabilities found.")

    # Print vulnerability chains if present
    chained_vulnerabilities = getattr(report, "chained_vulnerabilities", [])
    if chained_vulnerabilities:
        print("\nVulnerability Chains:")
        print("=" * 80)
        for chain in chained_vulnerabilities:
            print(f"\nChain Severity: {getattr(chain, 'combined_severity', 'N/A')}")
            print(f"Attack Path: {getattr(chain, 'attack_path', 'N/A')}")
            print("Vulnerabilities in chain:")
            for vuln in getattr(chain, "vulnerabilities", []):
                print(f"  - {getattr(vuln, 'type', 'N/A')} ({getattr(vuln, 'severity', 'N/A')})")
            print("-" * 40)

    # Save the report to a file
    if hasattr(report, "model_dump"):
        report_path = Path('vulnerability_report.json')
        with open(report_path, 'w') as f:
            json.dump(report.model_dump(), f, indent=2, default=str)
        print(f"\nDetailed report saved to {report_path}")
    else:
        print("Could not save report: model_dump() not found.")


if __name__ == "__main__":
    asyncio.run(main())