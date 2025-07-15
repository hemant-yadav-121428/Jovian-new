from flask_sqlalchemy import SQLAlchemy
from sqlalchemy.dialects.mysql import MEDIUMBLOB  # 👈 import this

db = SQLAlchemy()

def init_app(app):
    db.init_app(app)
    with app.app_context():
        db.create_all()

class User(db.Model):
    __tablename__ = 'login'
    id = db.Column('id', db.String(36), primary_key=True)
    email = db.Column('email', db.String(200), unique=True, nullable=False)
    password = db.Column('password', db.String(255), nullable=False)
    actor_id = db.Column('actor_id', db.String(36), nullable=True)
    
class Info_scan(db.Model):
    __tablename__='infoscan'
    id = db.Column('id', db.String(36), primary_key=True)
    date = db.Column('date', db.DateTime, nullable=True)
    actor_id = db.Column('actor_id', db.String(36), db.ForeignKey('actor.id'), nullable=False)
    sast_info_id = db.Column('sast_info_id', db.String(36), db.ForeignKey('info.id'), nullable=True)
    tm_info_id = db.Column('tm_info_id', db.String(36), db.ForeignKey('info.id'), nullable=True)
    dast_info_id = db.Column('dast_info_id', db.String(36), db.ForeignKey('info.id'), nullable=True)
    sca_info_id = db.Column('sca_info_id', db.String(36), db.ForeignKey('info.id'), nullable=True)

    actor = db.relationship('Actor')
    sast_info = db.relationship('Info', foreign_keys=[sast_info_id])
    tm_info = db.relationship('Info', foreign_keys=[tm_info_id])
    dast_info = db.relationship('Info', foreign_keys=[dast_info_id])
    sca_info = db.relationship('Info', foreign_keys=[sca_info_id])
    
    def to_dict(self):
        return {
            "id": self.id,
            "date": self.date.isoformat() if self.date else None,
            "actor_id": self.actor_id,
            "sast_info_id": self.sast_info_id,
            "tm_info_id": self.tm_info_id,
            "dast_info_id": self.dast_info_id,
            "sca_info_id": self.sca_info_id
        }

class Info(db.Model): 
    __tablename__ = "info"
    id = db.Column('id', db.String(36), primary_key=True)
    name = db.Column('name', db.String(200), nullable=False)
    repo_name = db.Column('repo_name', db.String(200), nullable=False)
    scan_date = db.Column('scan_date', db.DateTime)
    is_updated = db.Column('is_updated', db.Boolean, nullable=True)
    is_deleted = db.Column('is_deleted', db.Boolean, nullable=True)
    updated_on = db.Column('updated_on', db.DateTime)
    deleted_on = db.Column('deleted_on', db.DateTime)
    status = db.Column(
        'status',
        db.Enum('Not_Applicable','Not_Started', 'In_Progress', 'Completed', 'Failed', name='info_status_enum'),
        nullable=False,
        default='Not_Applicable'
    )
  
    threats = db.relationship("Threat", back_populates="info")
    threat_diagrams = db.relationship("ThreatDiagram", back_populates="info", foreign_keys="[ThreatDiagram.info_id]")
    info_actors = db.relationship("InfoActor", back_populates="info")

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "repo_name": self.repo_name,
            "scan_date": self.scan_date.isoformat() if self.scan_date else None,
            "is_updated": self.is_updated,
            "is_deleted": self.is_deleted,
            "updated_on": self.updated_on.isoformat() if self.updated_on else None,
            "deleted_on": self.deleted_on.isoformat() if self.deleted_on else None,
            "status": self.status,
           
        }

class ThreatDiagram(db.Model):
    __tablename__ = "threat_diagram"
    id = db.Column('id', db.String(36), primary_key=True)
    info_id = db.Column('info_id', db.String(36), db.ForeignKey("info.id"), nullable=False)

    sequence_diagram = db.Column('sequence_diagram', MEDIUMBLOB)
    flow_diagram = db.Column('flow_diagram', MEDIUMBLOB)

    info = db.relationship("Info", back_populates="threat_diagrams", foreign_keys=[info_id])

    def to_dict(self):
        return {
            "id": self.id,
            "info_id": self.info_id,
            "sequence_diagram": self.sequence_diagram,
            "flow_diagram": self.flow_diagram
        }

class Actor(db.Model):
    __tablename__ = "actor"
    id = db.Column('id', db.String(36), primary_key=True)
    name = db.Column('name', db.String(200), nullable=False)
    email = db.Column('email', db.String(200), nullable=False)
    added_on = db.Column('added_on', db.DateTime)
    updated_on = db.Column('updated_on', db.DateTime)
    status = db.Column(
        'status',
        db.Enum('enable', 'disable', name='actor_status_enum'),
        nullable=True
    )
    type = db.Column(
        'type',
        db.Enum('systemuser', 'individual', name='actor_type_enum'),
        nullable=True
    )
    description = db.Column('description', db.String(200))
    info_actors = db.relationship("InfoActor", back_populates="actor")

class Threat(db.Model):
    __tablename__ = "threat"
    id = db.Column('id', db.String(36), primary_key=True)
    info_id = db.Column('info_id', db.String(36), db.ForeignKey("info.id"), nullable=False)
    name = db.Column('name', db.String(100), nullable=False)
    scan_date = db.Column('scan_date', db.DateTime)
    scan_id = db.Column('scan_id', db.String(36))
    threat_title = db.Column('threat_title', db.Text)
    threat_description = db.Column('threat_description', db.Text)
    categories = db.Column('categories', db.Text)
    remediation = db.Column('remediation', db.Text)
    threat_date = db.Column('threat_date', db.DateTime)
    justification = db.Column('justification', db.Text)
    risk = db.Column(
        'risk',
        db.Enum('high', 'medium', 'low', name='threat_risk_enum'),
        nullable=True
    )
    is_updated = db.Column('is_updated', db.Boolean, nullable=True)
    is_deleted = db.Column('is_deleted', db.Boolean, nullable=True)
    updated_on = db.Column('updated_on', db.DateTime)
    deleted_on = db.Column('deleted_on', db.DateTime)
    status = db.Column(
        'status',
        db.Enum('notstarted', 'needinvestigation', 'notapplicable', 'mitigated', name='threat_status_enum'),
        nullable=True
    )
    info = db.relationship("Info", back_populates="threats")

    def to_dict(self):
        return {
            "id": self.id,
            "info_id": self.info_id,
            "name": self.name,
            "scan_date": self.scan_date.isoformat() if self.scan_date else None,
            "scan_id": self.scan_id,
            "threat_title": self.threat_title,
            "threat_description": self.threat_description,
            "categories": self.categories,
            "remediation": self.remediation,
            "threat_date": self.threat_date.isoformat() if self.threat_date else None,
            "justification": self.justification,
            "risk": self.risk,
            "is_updated": self.is_updated,
            "is_deleted": self.is_deleted,
            "updated_on": self.updated_on.isoformat() if self.updated_on else None,
            "deleted_on": self.deleted_on.isoformat() if self.deleted_on else None,
            "status": self.status
        }

class InfoActor(db.Model):
    __tablename__ = "info_actor"
    id = db.Column('id', db.String(36), primary_key=True)
    info_id = db.Column('info_id', db.String(36), db.ForeignKey("info.id"), nullable=False)
    actor_id = db.Column('actor_id', db.String(36), db.ForeignKey("actor.id"), nullable=False)
    is_updated = db.Column('is_updated', db.Boolean, nullable=True)
    updated_on = db.Column('updated_on', db.DateTime)
    comment = db.Column('comment', db.Text)
    info = db.relationship("Info", back_populates="info_actors")
    actor = db.relationship("Actor", back_populates="info_actors")

class InfoSummaryDto:
    def __init__(self, info):
        self.id = info.id
        self.name = info.name
        self.repo_name = info.repo_name
        self.scan_date = info.scan_date.isoformat() if info.scan_date else None
        self.is_updated = info.is_updated
        self.is_deleted = info.is_deleted
        self.updated_on = info.updated_on.isoformat() if info.updated_on else None
        self.deleted_on = info.deleted_on.isoformat() if info.deleted_on else None
        self.status = info.status

    def to_dict(self):
        return {
            "id": self.id,
            "name": self.name,
            "repo_name": self.repo_name,
            "scan_date": self.scan_date,
            "is_updated": self.is_updated,
            "is_deleted": self.is_deleted,
            "updated_on": self.updated_on,
            "deleted_on": self.deleted_on,
            "status": self.status
        }
