from mongoengine import (
    Document, EmbeddedDocument, StringField, EmailField, DateTimeField, BooleanField,
    ReferenceField, EnumField, BinaryField, ListField, EmbeddedDocumentField
)
from enum import Enum


# --- Enums ---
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

class ThreatRiskEnum(Enum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"

class ThreatStatusEnum(Enum):
    NOT_STARTED = "notstarted"
    NEED_INVESTIGATION = "needinvestigation"
    NOT_APPLICABLE = "notapplicable"
    MITIGATED = "mitigated"


# --- Models ---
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
    actor_id = ReferenceField(Actor)
    sast_info_id = ReferenceField(Info)
    tm_info_id = ReferenceField(Info)
    dast_info_id = ReferenceField(Info)
    sca_info_id = ReferenceField(Info)


class ThreatItem(EmbeddedDocument):
    name = StringField(required=True)
    scan_id = StringField()
    threat_title = StringField()
    threat_description = StringField()
    categories = StringField()
    remediation = StringField()
    threat_date = DateTimeField()
    risk = EnumField(ThreatRiskEnum)
    status = EnumField(ThreatStatusEnum)
    comment = StringField()


class ThreatReport(Document):
    meta = {'collection': 'threat_report'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    actor_id = ReferenceField(Actor, required=True)
    scan_date = DateTimeField()
    threats = ListField(EmbeddedDocumentField(ThreatItem))
    flow_diagram = BinaryField()
    sequence_diagram = BinaryField()


class SASTReport(Document):
    meta = {'collection': 'sast_report'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    actor_id = ReferenceField(Actor, required=True)
    reports = ListField()  # You can use EmbeddedDocumentField if you want a schema for each report
    created_on = DateTimeField()
    

