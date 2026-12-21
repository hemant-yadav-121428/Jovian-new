"""Which scanner handles which engine. Phase 2 registers SAST, SCA, DAST and threat model here."""
from jovian.config import get_settings
from jovian.dast.scanner import DastScanner, dast_available
from jovian.logic_review.scanner import LogicReviewScanner, logic_review_available
from jovian.models.enums import Engine
from jovian.scanners.base import Scanner
from jovian.scanners.demo import DemoScanner
from jovian.scanners.sast import SastScanner, sast_available
from jovian.scanners.trivy_sca import TrivyScanner, trivy_available
from jovian.threat_model.scanner import ThreatModelScanner, threat_model_available


def available_scanners() -> dict[Engine, Scanner]:
    scanners: dict[Engine, Scanner] = {}
    if threat_model_available():
        scanners[Engine.THREAT_MODEL] = ThreatModelScanner()
    if logic_review_available():
        scanners[Engine.LOGIC] = LogicReviewScanner()
    if dast_available():
        scanners[Engine.DAST] = DastScanner()
    if sast_available():
        scanners[Engine.SAST] = SastScanner()
    if trivy_available():
        scanners[Engine.SCA] = TrivyScanner()
    if get_settings().enable_demo_scanner:
        scanners[Engine.DEMO] = DemoScanner()
    return scanners


def get_scanner(engine: Engine) -> Scanner | None:
    return available_scanners().get(engine)
