from mongoengine import Document, StringField, DictField

class VulnerabilityReport(Document):
    id = StringField(required=True, primary_key=True)  # You can use a UUID or any unique string
    content = DictField(required=True)  # Stores the entire JSON report as a dictionary