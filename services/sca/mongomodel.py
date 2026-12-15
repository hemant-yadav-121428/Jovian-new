

from datetime import datetime, timedelta, timezone
from mongoengine import (
    Document, DictField, StringField, EmailField, DateTimeField, BooleanField,
    ReferenceField, EnumField, FileField
)
from enum import Enum

# IST timezone (UTC+5:30)
IST = timezone(timedelta(hours=5, minutes=30))



class ActorStatusEnum(Enum):
    ENABLE = "enable"
    DISABLE = "disable"

class ActorTypeEnum(Enum):
    SYSTEMUSER = "systemuser"
    INDIVIDUAL = "individual"

class InfoStatusEnum(Enum):
    NOT_APPLICABLE = "Not_Applicable"
    NOT_STARTED = "Not_Started"
    IN_PROGRESS = "In_Progress"
    COMPLETED = "Completed"
    FAILED = "Failed"

class Actor(Document):
    meta = {'collection': 'actor'}
    id = StringField(primary_key=True)
    name = StringField(required=True)
    email = EmailField(required=True)
    added_on = DateTimeField()
    updated_on = DateTimeField()
    status = EnumField(ActorStatusEnum)
    type = EnumField(ActorTypeEnum)
    description = StringField()


class Info(Document):
    meta = {'collection': 'info'}
    id = StringField(primary_key=True)
    name = StringField(required=True)
    repo_name = StringField(required=True)
    artifact_id = StringField()
    artifact_url = StringField()
    scan_date = DateTimeField()
    is_updated = BooleanField()
    is_deleted = BooleanField()
    updated_on = DateTimeField()
    deleted_on = DateTimeField()
    status = EnumField(InfoStatusEnum, default=InfoStatusEnum.NOT_APPLICABLE)


class InfoScan(Document):
    meta = {'collection': 'info_scan'}
    id = StringField(primary_key=True)
    date = DateTimeField()
    actor_id = ReferenceField(Actor, required=True)
    sast_info_id = ReferenceField(Info)
    tm_info_id = ReferenceField(Info)
    dast_info_id = ReferenceField(Info)
    sca_info_id = ReferenceField(Info)

class DASTScanStatus(Document):
    meta = {'collection': 'dast_report'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    status = StringField()
    target = StringField()
    results = DictField()           # Stores raw JSON/dictionary
    created_on = DateTimeField()

class SCAResult(Document):
    meta = {'collection': 'sca_report'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)   # Link to Info
    actor_id = StringField()                        # Who triggered scan
    file_id = StringField()                         # Uploaded file reference
    results = DictField()                           # Full Dependency-Check JSON
    created_on = DateTimeField(default=lambda: datetime.now(IST))


class SCAUploadedFile(Document):
    meta = {'collection': 'sca_files'}
    id = StringField(primary_key=True)
    file_name = StringField(required=True)
    content_type = StringField()
    file = FileField(required=True)
    created_on = DateTimeField(default=lambda: datetime.now(IST))
