"""Which scanner handles which engine. Phase 2 registers SAST, SCA, DAST and threat model here."""
from jovian.config import get_settings
from jovian.models.enums import Engine
from jovian.scanners.base import Scanner
from jovian.scanners.demo import DemoScanner


def available_scanners() -> dict[Engine, Scanner]:
    scanners: dict[Engine, Scanner] = {}
    if get_settings().enable_demo_scanner:
        scanners[Engine.DEMO] = DemoScanner()
    return scanners


def get_scanner(engine: Engine) -> Scanner | None:
    return available_scanners().get(engine)
