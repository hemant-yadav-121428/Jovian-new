import asyncio
import json
from pathlib import Path
from analyzer.code_analyzer import CodeAnalyzer

async def main():
    analyzer = CodeAnalyzer()
    vuln_app_path = Path('D:/jovian 2/Jovian Project/SeCoRA-main/examples/vulnerable_app.py')
    with open(vuln_app_path, 'r') as f:
        content = f.read()
    report = analyzer.analyze_code(content, str(vuln_app_path))
    if hasattr(report, "model_dump"):
        report_path = Path('vulnerability_report11.json')
        with open(report_path, 'w') as f:
            json.dump(report.model_dump(), f, indent=2, default=str)

if __name__ == "__main__":
    asyncio.run(main())
