"""Human-readable rendering of finding fields, shared by exports and reports."""
from jovian.models import Finding


def where(f: Finding) -> str:
    """One line saying where the issue is (file:line, URL + parameter, package@version, component)."""
    loc = f.location or {}
    kind = loc.get("kind")
    if kind == "file":
        return f"{loc.get('path')}:{loc.get('line_start') or ''}"
    if kind == "url":
        param = f" [{loc['parameter']}]" if loc.get("parameter") else ""
        return f"{loc.get('method', 'GET')} {loc.get('url')}{param}"
    if kind == "package":
        return f"{loc.get('name')}@{loc.get('version')} ({loc.get('manifest') or loc.get('ecosystem')})"
    if kind == "component":
        return str(loc.get("name"))
    return str(loc)
