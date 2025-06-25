from typing import Optional

import uvicorn
from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel
import asyncio
import logging
import traceback

# Configure logging with DEBUG level
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

from analyzer.code_analyzer import CodeAnalyzer
from models.vulnerability import VulnerabilityReport
from utils.file_handler import process_uploaded_file
from pathlib import Path
import json
from typing import List, Dict, Any

app = FastAPI(
    title="Secure Code Review AI Agent (SeCoRA) - AI SAST",
    description="AI-powered security vulnerability detection and remediation",
    version="0.1.0"
)

# Configure CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount static files directory
# app.mount("/static", StaticFiles(directory="static"), name="static")

# class AnalysisRequest(BaseModel):
#     repository_url: Optional[str] = None
#     branch: Optional[str] = "main"
#     scan_depth: Optional[int] = 3

# @app.get("/")
# async def serve_ui():
#     """
#     Serve the web UI for SAST report
#     """
#     return FileResponse("static/index.html")

# @app.post("/analyze/file", response_model=VulnerabilityReport)
# def analyze_file(file: UploadFile = File(...)) -> VulnerabilityReport:
#     """
#     Analyze a single file for security vulnerabilities

#     Args:
#         file: The file to analyze

#     Returns:
#         VulnerabilityReport: The vulnerability report
#     """
#     try:
#         logger.debug(f"Processing file: {file.filename}")
#         # Handle async process_uploaded_file in sync endpoint
#         file_content = asyncio.run(process_uploaded_file(file))
#         logger.debug(f"File content length: {len(file_content)}")
#         analyzer = CodeAnalyzer()
#         report = analyzer.analyze_code(file_content, file.filename)
#         logger.debug(f"Analysis report: {report}")
#         return report
#     except Exception as e:
#         logger.error(f"Error in analyze_file: {str(e)}")
#         logger.error(f"Stack trace: {traceback.format_exc()}")
#         raise HTTPException(status_code=500, detail=str(e))


@app.post("/analyze/files")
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
                logger.error(f"Error reading or analyzing {file_path}: {str(file_exc)}")
                combined_report["files"].append({
                    "filename": file_path,
                    "error": str(file_exc)
                })

        return combined_report

    except Exception as e:
        logger.error(f"Error in analyze_files: {str(e)}")
        logger.error(f"Stack trace: {traceback.format_exc()}")
        raise HTTPException(status_code=500, detail=str(e))


# @app.post("/analyze/repository", response_model=VulnerabilityReport)
# def analyze_repository(request: AnalysisRequest) -> VulnerabilityReport:
#     """
#     Analyze a git repository for security vulnerabilities

#     Args:
#         request: The analysis request

#     Returns:
#         VulnerabilityReport: The vulnerability report
#     """
#     try:
#         analyzer = CodeAnalyzer()
#         report = analyzer.analyze_repository(
#             request.repository_url,
#             request.branch,
#             request.scan_depth
#         )
#         return report
#     except Exception as e:
#         logger.error(f"Error in analyze_repository: {str(e)}")
#         logger.error(f"Stack trace: {traceback.format_exc()}")
#         raise HTTPException(status_code=500, detail=str(e))

@app.get("/health")
def health_check() -> dict:
    """
    Health check endpoint
    """
    return {"status": "healthy"}

def main():
    # Run the FastAPI app
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)

if __name__ == "__main__":
    main()