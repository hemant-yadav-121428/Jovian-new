from typing import Optional, List, Dict, Any, Union
from datetime import datetime
from pydantic import BaseModel, Field, root_validator
from motor.motor_asyncio import AsyncIOMotorDatabase
from bson import ObjectId
import logging

logger = logging.getLogger("scanner_models")

# --- Pydantic helpers for BSON ObjectId ---
class PyObjectId(str):
    @classmethod
    def __get_validators__(cls):
        yield cls.validate

    @classmethod
    def validate(cls, v):
        if isinstance(v, ObjectId):
            return str(v)
        if not isinstance(v, str):
            raise TypeError("ObjectId must be a string")
        try:
            return str(ObjectId(v))
        except Exception:
            raise ValueError("Invalid ObjectId")

# --- Vulnerability and related models ---

class Reference(BaseModel):
    source: Optional[str]
    url: Optional[str]
    name: Optional[str]

class CVSSv3(BaseModel):
    baseScore: Optional[float]
    attackVector: Optional[str]
    attackComplexity: Optional[str]
    privilegesRequired: Optional[str]
    userInteraction: Optional[str]
    scope: Optional[str]
    confidentialityImpact: Optional[str]
    integrityImpact: Optional[str]
    availabilityImpact: Optional[str]
    baseSeverity: Optional[str]
    exploitabilityScore: Optional[Union[float, str]]
    impactScore: Optional[Union[float, str]]
    version: Optional[str]

class CVSSv2(BaseModel):
    score: Optional[float]
    accessVector: Optional[str]
    accessComplexity: Optional[str]
    authenticationr: Optional[str]  # As per sample typo in source report
    confidentialityImpact: Optional[str]
    integrityImpact: Optional[str]
    availabilityImpact: Optional[str]
    severity: Optional[str]
    version: Optional[str]
    exploitabilityScore: Optional[Union[float, str]]
    impactScore: Optional[Union[float, str]]

class VulnerableSoftwareItem(BaseModel):
    id: Optional[str]
    vulnerabilityIdMatched: Optional[str]
    versionEndExcluding: Optional[str]

class VulnerableSoftware(BaseModel):
    software: Optional[VulnerableSoftwareItem]

class VulnerabilityEntry(BaseModel):
    source: Optional[str]
    name: Optional[str]
    severity: Optional[str]
    description: Optional[str]
    notes: Optional[str] = ""
    cwes: Optional[List[str]] = []
    cvssv3: Optional[CVSSv3]
    cvssv2: Optional[CVSSv2]
    references: Optional[List[Reference]] = []
    vulnerableSoftware: Optional[List[VulnerableSoftware]] = []

class PackageEntry(BaseModel):
    id: Optional[str]
    confidence: Optional[str]
    url: Optional[str]

class EvidenceEntry(BaseModel):
    type: Optional[str]
    confidence: Optional[str]
    source: Optional[str]
    name: Optional[str]
    value: Optional[str]

class EvidenceCollected(BaseModel):
    vendorEvidence: Optional[List[EvidenceEntry]] = []
    productEvidence: Optional[List[EvidenceEntry]] = []
    versionEvidence: Optional[List[EvidenceEntry]] = []

class Dependency(BaseModel):
    isVirtual: Optional[bool]
    fileName: Optional[str]
    filePath: Optional[str]
    md5: Optional[str] = None
    sha1: Optional[str] = None
    sha256: Optional[str] = None
    evidenceCollected: Optional[EvidenceCollected] = None
    packages: Optional[List[PackageEntry]] = []
    vulnerabilityIds: Optional[List[Dict[str, Any]]] = []
    vulnerabilities: Optional[List[VulnerabilityEntry]] = []

class ScanInfo(BaseModel):
    engineVersion: Optional[str]
    dataSource: Optional[List[Dict[str, Any]]] = []

class ProjectInfoCredits(BaseModel):
    NVD: Optional[str]
    CISA: Optional[str]
    NPM: Optional[str]
    RETIREJS: Optional[str]
    OSSINDEX: Optional[str]

class ProjectInfo(BaseModel):
    name: Optional[str]
    reportDate: Optional[datetime]
    credits: Optional[ProjectInfoCredits] = None

class FullReportSchema(BaseModel):
    reportSchema: Optional[str]
    scanInfo: Optional[ScanInfo]
    projectInfo: Optional[ProjectInfo]
    dependencies: Optional[List[Dependency]] = []

# --- Scan document stored in MongoDB ---

class ScanDocument(BaseModel):
    id: PyObjectId = Field(..., alias="_id")
    original_filename: str
    stored_filename: str
    status: str  # e.g., pending / scanning / completed / failed
    created_at: datetime
    completed_at: Optional[datetime] = None
    vulnerability_count: int = 0
    error_message: Optional[str] = None
    vulnerabilities: List[Dict[str, Any]] = []  # Flattened or stored as extracted
    raw_report_path: Optional[str] = None

    class Config:
        arbitrary_types_allowed = True
        json_encoders = {ObjectId: lambda oid: str(oid)}
        allow_population_by_field_name = True

# --- Repository abstraction ---

class ScanRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self._coll = db.scans
        # ensure indexes (id is primary by default)
        # you can create additional indexes like created_at TTL externally if desired

    async def create(self, doc: dict):
        await self._coll.insert_one(doc)

    async def get(self, scan_id: str) -> Optional[ScanDocument]:
        raw = await self._coll.find_one({"_id": scan_id})
        if not raw:
            return None
        return ScanDocument(**raw)

    async def update_status(self, scan_id: str, status: str, **fields):
        update_payload = {"status": status}
        update_payload.update(fields)
        await self._coll.update_one({"_id": scan_id}, {"$set": update_payload})

    async def append_vulnerabilities(self, scan_id: str, vulnerabilities: List[Dict[str, Any]]):
        await self._coll.update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "vulnerabilities": vulnerabilities,
                    "vulnerability_count": len(vulnerabilities)
                }
            }
        )

    async def mark_completed(self, scan_id: str, vulnerabilities: List[Dict[str, Any]], raw_report_path: str):
        now = datetime.utcnow()
        await self._coll.update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "status": "completed",
                    "completed_at": now,
                    "vulnerabilities": vulnerabilities,
                    "vulnerability_count": len(vulnerabilities),
                    "raw_report_path": raw_report_path,
                    "error_message": None
                }
            }
        )

    async def mark_failed(self, scan_id: str, error_message: str):
        now = datetime.utcnow()
        await self._coll.update_one(
            {"_id": scan_id},
            {
                "$set": {
                    "status": "failed",
                    "completed_at": now,
                    "error_message": error_message
                }
            }
        )

    async def list_recent(self, limit: int = 10) -> List[ScanDocument]:
        cursor = self._coll.find().sort("created_at", -1).limit(limit)
        results = []
        async for doc in cursor:
            results.append(ScanDocument(**doc))
        return results

    async def filter_vulns_by_severity(self, scan_id: str, severity: str) -> List[Dict[str, Any]]:
        doc = await self._coll.find_one({"_id": scan_id})
        if not doc:
            return []
        vulns = doc.get("vulnerabilities", [])
        return [v for v in vulns if (v.get("severity") or "").upper() == severity.upper()]
