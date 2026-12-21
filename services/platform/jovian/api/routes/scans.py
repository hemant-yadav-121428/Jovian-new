import json
import re
import uuid
from collections.abc import AsyncIterator

import redis.asyncio as aioredis
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, StreamingResponse
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session

from jovian.api.deps import DB, CurrentUser, audit, finding_for, project_for, require_org_role, scan_for
from jovian.config import get_settings
from jovian.dast.targets import TargetError, check_target
from jovian.db import SessionLocal
from jovian.models import Finding, Project, Scan, ThreatModel, Upload
from jovian.models.enums import Engine, Role, ScanStatus, ScanTrigger
from jovian.scanners.base import wants_source
from jovian.scanners.registry import available_scanners
from jovian.scans import events
from jovian.scans.retest import RETEST_KEY, history, last_scan
from jovian.scans.retest import plan as retest_plan
from jovian.scans.runner import scan_event
from jovian.scans.secrets import store_scan_secret, store_source_token
from jovian.schemas import Page, RetestIn, RetestInfo, ScanIn, ScanOut
from jovian.sources import SourceError, validate_repo_url

router = APIRouter(tags=["scans"])

HEARTBEAT_SECONDS = 15


@router.get("/engines", response_model=list[str])
def list_engines(user: CurrentUser) -> list[str]:
    """Engines that can be scanned with right now."""
    return [e.value for e in available_scanners()]


_SECRET_KEYS = {"token", "access_token", "password", "secret", "api_key", "apikey", "pat"}


def _has_secret_keys(value: object) -> bool:
    if isinstance(value, dict):
        return any(str(k).lower() in _SECRET_KEYS or _has_secret_keys(v) for k, v in value.items())
    if isinstance(value, list):
        return any(_has_secret_keys(v) for v in value)
    return False


def _unprocessable(detail: str) -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail)


def _validated_source(db: Session, project: Project, config: dict) -> dict:
    """Check the scan source up front so bad input fails fast instead of in the worker."""
    src = config.get("source") or {"type": "repo"}
    if not isinstance(src, dict):
        raise _unprocessable("config.source must be an object")
    kind = src.get("type", "repo")
    if kind == "repo":
        url = src.get("url") or project.repo_url
        if not url:
            raise _unprocessable("No repository: set the project's repo_url, pass source.url, or upload a ZIP")
        try:
            validate_repo_url(url)
        except SourceError as e:
            raise _unprocessable(str(e)) from None
        return {"type": "repo", "url": src.get("url"), "branch": src.get("branch")}
    if kind == "upload":
        try:
            upload = db.get(Upload, uuid.UUID(str(src.get("upload_id"))))
        except ValueError:
            upload = None
        if upload is None or upload.project_id != project.id:
            raise _unprocessable("Upload not found for this project")
        return {"type": "upload", "upload_id": str(upload.id)}
    raise _unprocessable("source.type must be 'repo' or 'upload'")


_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def _validated_dast_config(db: Session, project: Project, user, config: dict) -> dict:
    target_url = config.get("target_url") or project.target_url
    if not target_url:
        raise _unprocessable("No target: set the project's target_url or pass config.target_url")
    try:
        target = check_target(db, project.organization_id, target_url)
    except TargetError as e:
        raise _unprocessable(str(e)) from None
    mode = config.get("mode", "passive")
    if mode not in ("passive", "active"):
        raise _unprocessable("config.mode must be 'passive' or 'active'")
    if mode == "active":
        # Active testing sends attack payloads: only org admins may start it.
        require_org_role(db, user, project.organization_id, Role.ADMIN)
    settings = get_settings()
    try:
        minutes = int(config.get("max_minutes") or settings.dast_default_minutes)
    except (TypeError, ValueError):
        raise _unprocessable("config.max_minutes must be a number") from None
    if not 1 <= minutes <= settings.dast_max_minutes:
        raise _unprocessable(f"config.max_minutes must be between 1 and {settings.dast_max_minutes}")
    excludes = config.get("exclude_paths") or []
    if not isinstance(excludes, list) or len(excludes) > 50:
        raise _unprocessable("config.exclude_paths must be a list of up to 50 path patterns")
    for pattern in excludes:
        try:
            re.compile(str(pattern))
        except re.error:
            raise _unprocessable(f"Invalid exclude_paths pattern: {pattern}") from None
    for key in ("logged_in_regex", "logged_out_regex"):
        if config.get(key):
            if len(str(config[key])) > 300:
                raise _unprocessable(f"config.{key} is too long")
            try:
                re.compile(str(config[key]))
            except re.error:
                raise _unprocessable(f"config.{key} is not a valid regular expression") from None
    api_defs = {}
    for key in ("openapi_url", "graphql_url"):
        if config.get(key):
            if mode != "active":  # importing calls every operation, POST and DELETE included
                raise _unprocessable("Importing an API definition calls every endpoint in it, including ones that "
                                     "change or delete data, so it needs active mode")
            api_defs[key] = _validated_api_def_url(db, project.organization_id, str(config[key]), target)
    return {
        "target": target.url,
        "mode": mode,
        "max_minutes": minutes,
        "exclude_paths": [str(p) for p in excludes],
        # Headless-browser crawl is on by default: single-page apps hide most URLs from a plain crawler.
        "ajax_spider": bool(config.get("ajax_spider", True)),
        "include_informational": bool(config.get("include_informational")),
        "logged_in_regex": str(config.get("logged_in_regex") or "") or None,
        "logged_out_regex": str(config.get("logged_out_regex") or "") or None,
        "lab_target": target.lab,
        **api_defs,
    }


def _validated_api_def_url(db: Session, org_id: uuid.UUID, raw: str, target) -> str:
    """An OpenAPI/GraphQL definition URL must point at the same verified host as the scan target."""
    try:
        api_target = check_target(db, org_id, raw)
    except TargetError as e:
        raise _unprocessable(f"API definition URL: {e}") from None
    if api_target.origin != target.origin:
        raise _unprocessable("The API definition URL must be on the same host as the scan target")
    return api_target.url


def _validated_headers(headers: dict | None) -> dict[str, str]:
    out = {}
    for name, value in (headers or {}).items():
        raw = value.get_secret_value()
        if not _HEADER_NAME.match(name) or "\r" in raw or "\n" in raw or len(raw) > 8000:
            raise _unprocessable(f"Invalid auth header: {name}")
        out[name] = raw
    return out


@router.post("/projects/{project_id}/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def start_scan(project_id: uuid.UUID, body: ScanIn, request: Request, user: CurrentUser, db: DB) -> ScanOut:
    return _start(project_for(db, user, project_id, Role.MEMBER), body, request, user, db)


def _start(project: Project, body: ScanIn, request: Request, user, db: Session, *,
           retest_of: Finding | None = None) -> ScanOut:
    """Validate, queue and audit a scan. ``retest_of`` can only come from the retest endpoint, never from config."""
    scanner = available_scanners().get(body.engine)
    if scanner is None:
        hint = {
            Engine.THREAT_MODEL: " (threat modeling needs an AI key: set JOVIAN_AI_API_KEY)",
            Engine.DAST: " (needs the ZAP service and JOVIAN_ZAP_API_KEY)",
        }.get(body.engine, "")
        raise _unprocessable(f"Engine '{body.engine.value}' is not available{hint}")
    if _has_secret_keys(body.config):
        raise _unprocessable("Don't put credentials in config; use access_token / auth_headers")
    config = {k: v for k, v in body.config.items() if k != RETEST_KEY}
    if config.get("model_version") is not None:
        try:
            version = int(config["model_version"])
        except (TypeError, ValueError):
            raise _unprocessable("config.model_version must be a number") from None
        exists = db.scalar(select(ThreatModel.id).where(ThreatModel.project_id == project.id,
                                                        ThreatModel.version == version))
        if exists is None:
            raise _unprocessable(f"Threat model version {version} not found for this project")
        config["model_version"] = version
    if wants_source(scanner, config):
        config["source"] = _validated_source(db, project, config)
    headers: dict[str, str] = {}
    if getattr(scanner, "needs_verified_target", False):
        config = _validated_dast_config(db, project, user, config)
        headers = _validated_headers(body.auth_headers)
    if retest_of is not None:
        config[RETEST_KEY] = str(retest_of.id)

    scan = Scan(
        project_id=project.id,
        engine=body.engine,
        status=ScanStatus.QUEUED,
        trigger=ScanTrigger.MANUAL,
        requested_by_id=user.id,
        config=config,
        status_message="Queued",
    )
    db.add(scan)
    db.flush()
    audit(db, request, "scan.start", actor=user, organization_id=project.organization_id,
          target_type="scan", target_id=scan.id,
          data={"engine": body.engine.value, "private_repo_token": body.access_token is not None,
                "mode": config.get("mode"), "target": config.get("target"), "auth_headers": sorted(headers),
                "retest_of": config.get(RETEST_KEY)})
    db.commit()

    if body.access_token is not None and wants_source(scanner, config):
        store_source_token(scan.id, body.access_token.get_secret_value())
    if headers:
        store_scan_secret(scan.id, "auth_headers", headers)

    from jovian.worker.celery_app import run_scan

    run_scan.delay(str(scan.id))
    db.refresh(scan)
    return ScanOut.model_validate(scan)


@router.get("/findings/{finding_id}/retests", response_model=RetestInfo)
def retest_info(finding_id: uuid.UUID, user: CurrentUser, db: DB) -> dict:
    """Whether this finding can be retested, what must be supplied again, and earlier retests."""
    finding = finding_for(db, user, finding_id)
    scans = history(db, finding.project_id, {str(finding_id)}).get(str(finding_id), [])
    return retest_plan(finding, last_scan(db, finding)) | {
        "history": [{"scan_id": s.id, "status": s.status, "created_at": s.created_at, "finished_at": s.finished_at,
                     "result": ((s.summary or {}).get("retest") or {}).get("result"),
                     "detail": ((s.summary or {}).get("retest") or {}).get("detail") or s.error} for s in scans]}


@router.post("/findings/{finding_id}/retest", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def retest(finding_id: uuid.UUID, body: RetestIn, request: Request, user: CurrentUser, db: DB) -> ScanOut:
    """Run the scan that found this issue again, with the same settings, and record the answer for it."""
    finding = finding_for(db, user, finding_id, Role.MEMBER)
    before = last_scan(db, finding)
    how = retest_plan(finding, before)
    if not how["possible"]:
        raise _unprocessable(how["reason"])
    if "login" in how["needs"] and not body.auth_headers:
        raise _unprocessable("This was found while logged in: pass the login header again (it is never stored)")
    if "upload" in how["needs"] and body.upload_id is None:
        raise _unprocessable("This was found in an uploaded ZIP: upload the fixed code to retest it")
    running = history(db, finding.project_id, {str(finding_id)}).get(str(finding_id), [])
    if any(not s.status.is_terminal for s in running):
        raise HTTPException(status.HTTP_409_CONFLICT, "A retest of this issue is already running")
    config = dict(before.config or {})
    if "target" in config:
        config["target_url"] = config.pop("target")  # validated again: the domain may have been removed since
    if body.upload_id is not None and "source" in config:
        config["source"] = {"type": "upload", "upload_id": str(body.upload_id)}
    return _start(db.get(Project, finding.project_id),
                  ScanIn(engine=finding.engine, config=config, access_token=body.access_token,
                         auth_headers=body.auth_headers), request, user, db, retest_of=finding)


@router.get("/projects/{project_id}/scans", response_model=Page[ScanOut])
def list_scans(project_id: uuid.UUID, user: CurrentUser, db: DB, page: int = 1, size: int = 50) -> Page[ScanOut]:
    project_for(db, user, project_id)
    size, page = max(1, min(size, 200)), max(1, page)
    query = select(Scan).where(Scan.project_id == project_id)
    total = db.scalar(select(func.count()).select_from(query.subquery()))
    items = db.scalars(query.order_by(Scan.created_at.desc()).offset((page - 1) * size).limit(size)).all()
    return Page(items=[ScanOut.model_validate(s) for s in items], total=total or 0, page=page, size=size)


@router.get("/scans/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, user: CurrentUser, db: DB) -> ScanOut:
    return ScanOut.model_validate(scan_for(db, user, scan_id))


@router.get("/scans/{scan_id}/sbom")
def get_sbom(scan_id: uuid.UUID, user: CurrentUser, db: DB) -> JSONResponse:
    """CycloneDX SBOM produced by an SCA scan."""
    scan = scan_for(db, user, scan_id)
    sbom = (scan.artifacts or {}).get("sbom")
    if sbom is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "This scan has no SBOM")
    return JSONResponse(
        sbom,
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
    )


@router.post("/scans/{scan_id}/cancel", response_model=ScanOut)
def cancel_scan(scan_id: uuid.UUID, request: Request, user: CurrentUser, db: DB) -> ScanOut:
    scan = scan_for(db, user, scan_id, Role.MEMBER)
    if scan.status.is_terminal:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Scan already {scan.status.value}")
    # Queued: cancel right away (the worker skips non-queued scans). Running: ask the worker.
    cancelled_now = db.execute(
        update(Scan)
        .where(Scan.id == scan.id, Scan.status == ScanStatus.QUEUED)
        .values(status=ScanStatus.CANCELLED, status_message="Cancelled", finished_at=func.now())
    ).rowcount
    if not cancelled_now:
        scan.cancel_requested = True
        events.request_cancel(scan.id)
    audit(db, request, "scan.cancel", actor=user, target_type="scan", target_id=scan.id)
    db.commit()
    db.refresh(scan)
    if cancelled_now:
        events.publish(scan.id, scan_event(scan))
    return ScanOut.model_validate(scan)


@router.get("/scans/{scan_id}/events")
async def scan_events(scan_id: uuid.UUID, request: Request) -> StreamingResponse:
    """Server-sent events with scan progress until the scan finishes.

    Auth uses the access cookie (EventSource can't set headers) or a Bearer header.
    """

    def authorize() -> dict:
        from jovian.api.deps import get_current_user

        with SessionLocal() as db:
            user = get_current_user(request, db)
            return scan_event(scan_for(db, user, scan_id))

    initial = await run_in_threadpool(authorize)

    async def stream() -> AsyncIterator[str]:
        yield _sse(initial)
        if ScanStatus(initial["status"]).is_terminal:
            return
        conn = aioredis.from_url(get_settings().redis_url)
        pubsub = conn.pubsub()
        await pubsub.subscribe(events.channel(scan_id))
        try:
            # Re-read after subscribing so an update between the first read and subscribe isn't lost.
            latest = await run_in_threadpool(_current_event, scan_id)
            if latest != initial:
                yield _sse(latest)
                if ScanStatus(latest["status"]).is_terminal:
                    return
            while not await request.is_disconnected():
                msg = await pubsub.get_message(ignore_subscribe_messages=True, timeout=HEARTBEAT_SECONDS)
                if msg is None:
                    yield ": keep-alive\n\n"
                    continue
                data = json.loads(msg["data"])
                yield _sse(data)
                if ScanStatus(data["status"]).is_terminal:
                    return
        finally:
            await pubsub.unsubscribe()
            await pubsub.aclose()
            await conn.aclose()

    return StreamingResponse(
        stream(),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


def _current_event(scan_id: uuid.UUID) -> dict:
    with SessionLocal() as db:
        return scan_event(db.get(Scan, scan_id))


def _sse(data: dict) -> str:
    return f"event: scan\ndata: {json.dumps(data, default=str)}\n\n"

