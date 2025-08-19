from mongoengine import (
    Document, StringField, DateTimeField, DictField, ReferenceField, EnumField
)
from enum import Enum
from datetime import datetime

class InfoStatusEnum(str, Enum):
    PENDING = "PENDING"
    RUNNING = "RUNNING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"

class Info(Document):
    meta = {"collection": "info"}
    id = StringField(primary_key=True)
    target = StringField(required=True)
    status = EnumField(InfoStatusEnum, default=InfoStatusEnum.PENDING)
    created_on = DateTimeField(default=datetime.utcnow)

class SCAStatus(Document):
    meta = {"collection": "sca_scan_status"}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    status = StringField()
    target = StringField()
    results = DictField()
    created_on = DateTimeField(default=datetime.utcnow)
