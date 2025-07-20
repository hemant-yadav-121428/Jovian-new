from mongoengine import (
    Document, StringField, EmailField, DateTimeField, BooleanField,
    ReferenceField, EnumField, BinaryField, ListField, connect
)
from enum import Enum

# Connect to MongoDB
connect('your_db_name', host='localhost', port=27017)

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

class User(Document):
    meta = {'collection': 'login'}
    id = StringField(primary_key=True)
    email = EmailField(required=True, unique=True)
    password = StringField(required=True)
    actor_id = StringField()  # Use ReferenceField if needed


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
    scan_date = DateTimeField()
    is_updated = BooleanField()
    is_deleted = BooleanField()
    updated_on = DateTimeField()
    deleted_on = DateTimeField()
    status = EnumField(InfoStatusEnum, default=InfoStatusEnum.NOT_APPLICABLE)


class InfoScan(Document):
    meta = {'collection': 'infoscan'}
    id = StringField(primary_key=True)
    date = DateTimeField()
    actor_id = ReferenceField(Actor, required=True)
    sast_info_id = ReferenceField(Info)
    tm_info_id = ReferenceField(Info)
    dast_info_id = ReferenceField(Info)
    sca_info_id = ReferenceField(Info)


class ThreatDiagram(Document):
    meta = {'collection': 'threat_diagram'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    sequence_diagram = BinaryField()
    flow_diagram = BinaryField()


class Threat(Document):
    meta = {'collection': 'threat'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    name = StringField(required=True)
    scan_date = DateTimeField()
    scan_id = StringField()
    threat_title = StringField()
    threat_description = StringField()
    categories = StringField()
    remediation = StringField()
    threat_date = DateTimeField()
    justification = StringField()
    risk = EnumField(ThreatRiskEnum)
    is_updated = BooleanField()
    is_deleted = BooleanField()
    updated_on = DateTimeField()
    deleted_on = DateTimeField()
    status = EnumField(ThreatStatusEnum)


class InfoActor(Document):
    meta = {'collection': 'info_actor'}
    id = StringField(primary_key=True)
    info_id = ReferenceField(Info, required=True)
    actor_id = ReferenceField(Actor, required=True)
    is_updated = BooleanField()
    updated_on = DateTimeField()
    comment = StringField()
