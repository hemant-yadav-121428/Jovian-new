import json
import uuid
from collections.abc import AsyncIterator

import redis.asyncio as aioredis
from fastapi import APIRouter, HTTPException, Request, status
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse
from sqlalchemy import func, select, update

from jovian.api.deps import DB, CurrentUser, audit, project_for, scan_for
from jovian.config import get_settings
from jovian.db import SessionLocal
from jovian.models import Scan
from jovian.models.enums import Role, ScanStatus, ScanTrigger
from jovian.scanners.registry import available_scanners
from jovian.scans import events
from jovian.scans.runner import scan_event
from jovian.schemas import Page, ScanIn, ScanOut

router = APIRouter(tags=["scans"])

HEARTBEAT_SECONDS = 15


@router.get("/engines", response_model=list[str])
def list_engines(user: CurrentUser) -> list[str]:
    """Engines that can be scanned with right now."""
    return [e.value for e in available_scanners()]


@router.post("/projects/{project_id}/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
def start_scan(project_id: uuid.UUID, body: ScanIn, request: Request, user: CurrentUser, db: DB) -> ScanOut:
    project = project_for(db, user, project_id, Role.MEMBER)
    if body.engine not in available_scanners():
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, f"Engine '{body.engine.value}' is not available")
    scan = Scan(
        project_id=project.id,
        engine=body.engine,
        status=ScanStatus.QUEUED,
        trigger=ScanTrigger.MANUAL,
        requested_by_id=user.id,
        config=body.config,
        status_message="Queued",
    )
    db.add(scan)
    db.flush()
    audit(db, request, "scan.start", actor=user, organization_id=project.organization_id,
          target_type="scan", target_id=scan.id, data={"engine": body.engine.value})
    db.commit()

    from jovian.worker.celery_app import run_scan

    run_scan.delay(str(scan.id))
    db.refresh(scan)
    return ScanOut.model_validate(scan)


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

