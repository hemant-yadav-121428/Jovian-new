from http.client import HTTPException
import traceback
from typing import List
from SAST.code_analyzer import CodeAnalyzer
from config import Config


def analyze_files(file_paths: List[str]):
    """
    Analyze multiple files for security vulnerabilities.

    Args:
        file_paths (List[str]): List of file paths (filenames only) to analyze.

    Returns:
        dict: The combined vulnerability report for all files.
    """
    try:
        analyzer = CodeAnalyzer()
        combined_report = {"files": []}

        for file_path in file_paths:
            try:
                with open(file_path, "r", encoding="utf-8") as f:
                    content = f.read()
                report = analyzer.analyze_code(content, file_path)
                if hasattr(report, "model_dump"):
                    combined_report["files"].append({
                        "filename": file_path,
                        "report": report.model_dump()
                    })
            except Exception as file_exc:
                Config.logger.error(f"Error reading or analyzing {file_path}: {str(file_exc)}")
                combined_report["files"].append({
                    "filename": file_path,
                    "error": str(file_exc)
                })

        return combined_report

    except Exception as e:
        Config.logger.error(f"Error in analyze_files: {str(e)}")
        Config.logger.error(f"Stack trace: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))