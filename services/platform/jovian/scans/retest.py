"""Retesting a finding: run the scan that found it again and say honestly what the result means.

A retest re-runs the whole scan with the same settings (no scanner here can check one finding alone) and then
answers for that one finding:

- ``still_present``  the scan reported it again
- ``changed``        the original is gone, but the same kind of issue was newly reported in the same place
- ``not_found``      the scan looked where it should have and didn't report it
- ``inconclusive``   it wasn't reported, but this scan couldn't have told (out of time, not logged in, ...)

The answer is kept on the scan (``summary["retest"]``), so the history is simply the scans with ``retest_of``.
"""
import uuid
from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from jovian.findings.display import where
from jovian.models import Finding, Project, Scan, ScanFinding
from jovian.models.enums import Engine

STILL_PRESENT, CHANGED, NOT_FOUND, INCONCLUSIVE = "still_present", "changed", "not_found", "inconclusive"
RETEST_KEY = "retest_of"

# Why "not found" is weaker than "fixed", per engine.
_NOT_FOUND_TEXT = {
    Engine.LOGIC: "The line of code it pointed at is gone. The logic review reads code, it doesn't test it, so have a "
                  "person confirm the fix.",
    Engine.DAST: "The scanner visited the page again and no longer reports it.",
    Engine.SCA: "The vulnerable version is no longer in the dependency list.",
    Engine.SAST: "The code scan no longer reports it.",
}


def _source(config: dict | None, project: Project) -> tuple | None:
    """Which code a scan read: (repository, branch), or None for an uploaded ZIP."""
    src = (config or {}).get("source") or {}
    if src.get("type", "repo") != "repo":
        return None
    url = (src.get("url") or project.repo_url or "").rstrip("/").removesuffix(".git").lower()
    return url, src.get("branch") or project.default_branch or ""


def scope_guard(db: Session, scan: Scan, project: Project) -> Callable[[Finding], str | None]:
    """Reason to leave an unreported finding open because this scan read other code than the one that found it."""
    if scan.engine not in (Engine.SAST, Engine.SCA, Engine.LOGIC):
        return lambda f: None
    mine = _source(scan.config, project)
    seen: dict[uuid.UUID | None, str | None] = {}

    def reason(f: Finding) -> str | None:
        if f.last_seen_scan_id not in seen:
            before = db.get(Scan, f.last_seen_scan_id) if f.last_seen_scan_id else None
            other = _source(before.config, project) if before else None
            # An uploaded ZIP has no identity to compare, so it is taken as the same app.
            differs = mine is not None and other is not None and mine != other
            seen[f.last_seen_scan_id] = (
                f"this scan read another repository or branch ({mine[0]} {mine[1]})".strip() if differs else None)
        return seen[f.last_seen_scan_id]
    return reason


def same_code(db: Session, commit: str | None) -> Callable[[Finding], bool]:
    """Whether the scan that last saw a finding read exactly this commit."""
    def check(f: Finding) -> bool:
        before = last_scan(db, f)
        old = ((before.artifacts or {}).get("source") or {}).get("commit") if before else None
        return bool(commit) and old == commit
    return check


def _same_place(a: Finding, b: Finding) -> bool:
    x, y = a.location or {}, b.location or {}
    keys = {"file": ("path",), "url": ("url", "parameter"), "package": ("name", "manifest")}.get(x.get("kind"))
    return bool(keys) and x.get("kind") == y.get("kind") and all(x.get(k) == y.get(k) for k in keys)


def judge(db: Session, scan: Scan, unseen_reason: Callable[[Finding], str | None],
          unchanged: Callable[[Finding], bool] = lambda f: False) -> dict[str, Any] | None:
    """The retest's answer, after this scan's findings were stored. None if the scan isn't a retest."""
    wanted = (scan.config or {}).get(RETEST_KEY)
    finding = db.get(Finding, uuid.UUID(wanted)) if wanted else None
    if finding is None or finding.project_id != scan.project_id:
        return None
    seen = db.scalars(select(Finding).join(ScanFinding, ScanFinding.finding_id == Finding.id)
                      .where(ScanFinding.scan_id == scan.id)).all()
    if any(f.id == finding.id for f in seen):
        return {"finding_id": wanted, "result": STILL_PRESENT, "detail": "The scan reported it again."}
    reason = unseen_reason(finding)
    if reason:
        return {"finding_id": wanted, "result": INCONCLUSIVE,
                "detail": f"Not reported this time, but that proves nothing: {reason}."}
    fresh = set(db.scalars(select(ScanFinding.finding_id).where(ScanFinding.scan_id == scan.id,
                                                                ScanFinding.is_new.is_(True))))
    similar = next((f for f in seen
                    if f.id in fresh and f.rule_id == finding.rule_id and _same_place(f, finding)), None)
    if similar is not None:
        return {"finding_id": wanted, "result": CHANGED, "similar_id": str(similar.id),
                "detail": f"The original is gone, but the same kind of issue is now reported at {where(similar)}."}
    if unchanged(finding):
        return {"finding_id": wanted, "result": INCONCLUSIVE,
                "detail": "Not reported this time, but the scan read the same version of the code as before. Something "
                          "in the scanner changed, not your code. Push the fix, then retest."}
    return {"finding_id": wanted, "result": NOT_FOUND,
            "detail": _NOT_FOUND_TEXT.get(finding.engine, "The scan no longer reports it.")}


def last_scan(db: Session, finding: Finding) -> Scan | None:
    return db.get(Scan, finding.last_seen_scan_id) if finding.last_seen_scan_id else None


def plan(finding: Finding, scan: Scan | None) -> dict[str, Any]:
    """Whether and how a finding can be retested, and what the user must supply again."""
    out: dict[str, Any] = {"possible": False, "reason": None, "needs": [], "mode": None, "max_minutes": None}
    if finding.engine == Engine.THREAT_MODEL:
        out["reason"] = "A threat is a design risk, not something a scan can retest. Re-run the threat model instead."
    elif scan is None:
        out["reason"] = "The scan that found this is no longer stored. Start a new scan instead."
    else:
        config = scan.config or {}
        out["possible"] = True
        out["mode"], out["max_minutes"] = config.get("mode"), config.get("max_minutes")
        if (config.get("source") or {}).get("type") == "upload":
            out["needs"].append("upload")  # the same ZIP would only repeat the old answer
        if (finding.extra or {}).get("authenticated"):
            out["needs"].append("login")
    return out


def history(db: Session, project_id: uuid.UUID, finding_ids: set[str] | None = None) -> dict[str, list[Scan]]:
    """Retest scans per finding id, newest first."""
    query = select(Scan).where(Scan.project_id == project_id, Scan.config[RETEST_KEY].as_string().is_not(None))
    out: dict[str, list[Scan]] = {}
    for s in db.scalars(query.order_by(Scan.created_at.desc())):
        fid = s.config[RETEST_KEY]
        if finding_ids is None or fid in finding_ids:
            out.setdefault(fid, []).append(s)
    return out
