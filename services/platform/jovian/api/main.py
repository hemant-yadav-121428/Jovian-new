"""FastAPI application: all routes live under /api/v1."""
import logging

from fastapi import APIRouter, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from jovian.api.routes import auth, domains, findings, projects, reports, scans, team, threat_models, uploads
from jovian.config import get_settings
from jovian.db import SessionLocal

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

settings = get_settings()

app = FastAPI(
    title="Jovian Platform API",
    version="0.1.0",
    docs_url="/api/v1/docs",
    redoc_url=None,
    openapi_url="/api/v1/openapi.json",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,  # cookies
    allow_methods=["GET", "POST", "PATCH", "DELETE"],
    allow_headers=["Authorization", "Content-Type"],
)

api = APIRouter(prefix="/api/v1")


@api.get("/health", tags=["health"])
def health() -> dict:
    with SessionLocal() as db:
        db.execute(text("SELECT 1"))
    return {"status": "ok"}


api.include_router(auth.router)
api.include_router(projects.router)
api.include_router(scans.router)
api.include_router(findings.router)
api.include_router(uploads.router)
api.include_router(domains.router)
api.include_router(threat_models.router)
api.include_router(reports.router)
api.include_router(team.router)
app.include_router(api)
