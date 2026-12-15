"""ZIP uploads of source code, used as a scan source instead of a git repository."""
import hashlib
import uuid
from pathlib import Path

from fastapi import APIRouter, HTTPException, Request, UploadFile, status

from jovian.api.deps import DB, CurrentUser, audit, project_for
from jovian.config import get_settings
from jovian.models import Upload
from jovian.models.enums import Role
from jovian.schemas import UploadOut

router = APIRouter(tags=["uploads"])

_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")  # normal / empty archive
_CHUNK = 1024 * 1024


@router.post("/projects/{project_id}/uploads", response_model=UploadOut, status_code=status.HTTP_201_CREATED)
async def upload_source(
    project_id: uuid.UUID, file: UploadFile, request: Request, user: CurrentUser, db: DB
) -> UploadOut:
    project = project_for(db, user, project_id, Role.MEMBER)
    settings = get_settings()
    limit = settings.max_upload_mb * 1024 * 1024

    upload_dir = Path(settings.upload_dir)
    upload_dir.mkdir(parents=True, exist_ok=True)
    upload_id = uuid.uuid4()
    storage_name = f"{upload_id}.zip"
    path = upload_dir / storage_name

    digest, size = hashlib.sha256(), 0
    try:
        first = await file.read(_CHUNK)
        if not first.startswith(_ZIP_MAGIC):
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "Upload must be a ZIP archive")
        with open(path, "wb") as out:
            chunk = first
            while chunk:
                size += len(chunk)
                if size > limit:
                    raise HTTPException(
                        status.HTTP_413_CONTENT_TOO_LARGE, f"Upload exceeds {settings.max_upload_mb} MB"
                    )
                digest.update(chunk)
                out.write(chunk)
                chunk = await file.read(_CHUNK)
    except HTTPException:
        path.unlink(missing_ok=True)
        raise

    upload = Upload(
        id=upload_id,
        project_id=project.id,
        uploaded_by_id=user.id,
        filename=(file.filename or "upload.zip")[:300],
        size_bytes=size,
        sha256=digest.hexdigest(),
        storage_name=storage_name,
    )
    db.add(upload)
    audit(db, request, "upload.create", actor=user, organization_id=project.organization_id,
          target_type="upload", target_id=upload.id, data={"filename": upload.filename, "size": size})
    db.commit()
    return UploadOut.model_validate(upload)
