from mongoengine import Document, StringField, DateTimeField, ListField, DictField, EmbeddedDocument, EmbeddedDocumentField, IntField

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