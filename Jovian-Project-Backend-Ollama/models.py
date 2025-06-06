from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

def init_app(app):
    db.init_app(app)

class User(db.Model):
    __tablename__ = 'LOGIN'
    id = db.Column('ID', db.String(36), primary_key=True)
    email = db.Column('Email', db.String(200), unique=True, nullable=False)
    password = db.Column('Password', db.String(255), nullable=False)
    actor_id = db.Column('ActorID', db.String(36), nullable=True)

class Info(db.Model): 
    __tablename__ = "INFO"
    id = db.Column('ID', db.String(36), primary_key=True)
    name = db.Column('Name', db.String(200), nullable=False)
    repo_name = db.Column('RepoName', db.String(200), nullable=False)
    scan_date = db.Column('ScanDate', db.DateTime)
    is_updated = db.Column('IsUpdated', db.Boolean, nullable=True)
    is_deleted = db.Column('IsDeleted', db.Boolean, nullable=True)
    updated_on = db.Column('UpdatedOn', db.DateTime)
    deleted_on = db.Column('DeletedOn', db.DateTime)
    status = db.Column(
        'Status',
        db.Enum('notstarted','inprogress','completed', name='info_status_enum'),
        nullable=True
    )
    threats = db.relationship("Threat", back_populates="info")
    threat_diagrams = db.relationship("ThreatDiagram", back_populates="info", foreign_keys="[ThreatDiagram.info_id]")
    info_actors = db.relationship("InfoActor", back_populates="info")
    def to_dict(self):
        return {
            "ID": self.id,
            "Name": self.name,
            "RepoName": self.repo_name,
            "ScanDate": self.scan_date.isoformat() if self.scan_date else None,
            "IsUpdated": self.is_updated,
            "IsDeleted": self.is_deleted,
            "UpdatedOn": self.updated_on.isoformat() if self.updated_on else None,
            "DeletedOn": self.deleted_on.isoformat() if self.deleted_on else None,
            "Status": self.status
        }

class ThreatDiagram(db.Model):
    __tablename__ = "THREATDIAGRAM"
    id = db.Column('ID', db.String(36), primary_key=True)
    info_id = db.Column('InfoID', db.String(36), db.ForeignKey("INFO.ID"), nullable=False)
    sequence_diagram = db.Column('SequenceDiagram', db.Text)
    flow_diagram = db.Column('FlowDiagram', db.Text)
    info = db.relationship("Info", back_populates="threat_diagrams", foreign_keys=[info_id])

    def to_dict(self):
        return {
            "ID": self.id,
            "InfoID": self.info_id,
            "SequenceDiagram": self.sequence_diagram,
            "FlowDiagram": self.flow_diagram
        }

class Actor(db.Model):
    __tablename__ = "ACTOR"
    id = db.Column('ID', db.String(36), primary_key=True)
    name = db.Column('Name', db.String(200), nullable=False)
    email = db.Column('Email', db.String(200), nullable=False)
    added_on = db.Column('AddedOn', db.DateTime)
    updated_on = db.Column('UpdatedOn', db.DateTime)
    status = db.Column(
        'Status',
        db.Enum('enable', 'disable', name='actor_status_enum'),
        nullable=True
    )
    type = db.Column(
        'Type',
        db.Enum('systemuser', 'individual', name='actor_type_enum'),
        nullable=True
    )
    description = db.Column('Description', db.String(200))
    info_actors = db.relationship("InfoActor", back_populates="actor")


class Threat(db.Model):
    __tablename__ = "THREAT"
    id = db.Column('ID', db.String(36), primary_key=True)
    info_id = db.Column('InfoID', db.String(36), db.ForeignKey("INFO.ID"), nullable=False)
    name = db.Column('Name', db.String(100), nullable=False)
    scan_date = db.Column('ScanDate', db.DateTime)
    scan_id = db.Column('ScanID', db.String(36))
    threat_title = db.Column('ThreatTitle', db.Text)
    threat_description = db.Column('ThreatDescription', db.Text)
    categories = db.Column('Categories', db.Text)
    remediation = db.Column('Remediation', db.Text)
    threat_date = db.Column('ThreatDate', db.DateTime)
    justification = db.Column('Justification', db.Text)
    risk = db.Column(
        'Risk',
        db.Enum('high', 'medium', 'low', name='threat_risk_enum'),
        nullable=True
    )
    is_updated = db.Column('IsUpdated', db.Boolean, nullable=True)
    is_deleted = db.Column('IsDeleted', db.Boolean, nullable=True)
    updated_on = db.Column('UpdatedOn', db.DateTime)
    deleted_on = db.Column('DeletedOn', db.DateTime)
    status = db.Column(
        'Status',
        db.Enum('notstarted', 'needinvestigation', 'notapplicable', 'mitigated', name='threat_status_enum'),
        nullable=True
    )
    info = db.relationship("Info", back_populates="threats")


    def to_dict(self):
        return {
            "ID": self.id,
            "InfoID": self.info_id,
            "Name": self.name,
            "ScanDate": self.scan_date.isoformat() if self.scan_date else None,
            "ScanID": self.scan_id,
            "ThreatTitle": self.threat_title,
            "ThreatDescription": self.threat_description,
            "Categories": self.categories,
            "Remediation": self.remediation,
            "ThreatDate": self.threat_date.isoformat() if self.threat_date else None,
            "Justification": self.justification,
            "Risk": self.risk,
            "IsUpdated": self.is_updated,
            "IsDeleted": self.is_deleted,
            "UpdatedOn": self.updated_on.isoformat() if self.updated_on else None,
            "DeletedOn": self.deleted_on.isoformat() if self.deleted_on else None,
            "Status": self.status
        }

class InfoActor(db.Model):
    __tablename__ = "INFO_ACTOR"
    id = db.Column('ID', db.String(36), primary_key=True)
    info_id = db.Column('InfoID', db.String(36), db.ForeignKey("INFO.ID"), nullable=False)
    actor_id = db.Column('ActorID', db.String(36), db.ForeignKey("ACTOR.ID"), nullable=False)
    is_updated = db.Column('IsUpdated', db.Boolean, nullable=True)
    updated_on = db.Column('UpdatedOn', db.DateTime)
    comment = db.Column('Comment', db.Text)
    info = db.relationship("Info", back_populates="info_actors")
    actor = db.relationship("Actor", back_populates="info_actors")


    

class InfoSummaryDto:
    def __init__(self, info):
        self.ID = info.id
        self.Name = info.name
        self.RepoName = info.repo_name
        self.ScanDate = info.scan_date.isoformat() if info.scan_date else None
        self.IsUpdated = info.is_updated
        self.IsDeleted = info.is_deleted
        self.UpdatedOn = info.updated_on.isoformat() if info.updated_on else None
        self.DeletedOn = info.deleted_on.isoformat() if info.deleted_on else None
        self.Status = info.status



    def to_dict(self):
        return {
            "ID": self.ID,
            "Name": self.Name,
            "RepoName": self.RepoName,
            "ScanDate": self.ScanDate,
            "IsUpdated": self.IsUpdated,
            "IsDeleted": self.IsDeleted,
            "UpdatedOn": self.UpdatedOn,
            "DeletedOn": self.DeletedOn,
            "Status": self.Status
        }
