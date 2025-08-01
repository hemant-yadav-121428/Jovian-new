

from mongoengine import (
    Document, DictField, StringField, EmailField, DateTimeField, BooleanField,
    ReferenceField, EnumField
)
from enum import Enum
# class DASTAlertInstance(EmbeddedDocument):
#     id = StringField()
#     uri = StringField()
#     method = StringField()
#     param = StringField()
#     attack = StringField()
#     evidence = StringField()
#     otherinfo = StringField()

# class DASTAlert(EmbeddedDocument):
#     pluginid = StringField()
#     alertRef = StringField()
#     alert = StringField()
#     name = StringField()
#     riskcode = StringField()
#     confidence = StringField()
#     riskdesc = StringField()
#     desc = StringField()
#     instances = ListField(EmbeddedDocumentField(DASTAlertInstance))
#     count = StringField()
#     solution = StringField()
#     otherinfo = StringField()
#     reference = StringField()
#     cweid = StringField()
#     wascid = StringField()
#     sourceid = StringField()
        

# class DASTSite(EmbeddedDocument):
#     name = StringField(db_field='@name')
#     host = StringField(db_field='@host')
#     port = StringField(db_field='@port')
#     ssl = StringField(db_field='@ssl')
#     alerts = ListField(EmbeddedDocumentField(DASTAlert))

# class ZAPResult(EmbeddedDocument):
#     programName = StringField(db_field='@programName')
#     version = StringField(db_field='@version')
#     generated = StringField(db_field='@generated')
#     site = ListField(EmbeddedDocumentField(DASTSite))
#     sequences = ListField(DictField())

# class DASTResults(EmbeddedDocument):
#     zap = EmbeddedDocumentField(ZAPResult)
#     cms_detect = StringField()

class DASTScanStatus(Document):
    meta = {'collection': 'dast_scan_status'}
    status = StringField()
    target = StringField()
    results = DictField()           # Stores raw JSON/dictionary
    created_on = DateTimeField()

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

