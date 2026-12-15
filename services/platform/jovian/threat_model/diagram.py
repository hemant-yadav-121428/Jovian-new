"""Mermaid data-flow diagram from an architecture model (rendered by the frontend)."""
from jovian.threat_model.schema import ArchitectureModel

_SHAPES = {
    "user": ('(("', '"))'),
    "database": ('[("', '")]'),
    "cache": ('[("', '")]'),
    "storage": ('[("', '")]'),
    "queue": ('[/"', '"/]'),
    "external_service": ('{{"', '"}}'),
    "identity_provider": ('{{"', '"}}'),
}


def _text(value: str) -> str:
    return value.replace('"', "'").replace("\n", " ")[:80]


def _node(component) -> str:
    left, right = _SHAPES.get(component.type, ('["', '"]'))
    tech = f"<br/><small>{_text(component.technology)}</small>" if component.technology else ""
    return f"{component.id.replace('-', '_')}{left}{_text(component.name)}{tech}{right}"


def to_mermaid(model: ArchitectureModel) -> str:
    lines = ["flowchart LR"]
    placed = set()
    for b in model.boundaries:
        lines.append(f'  subgraph {b.id.replace("-", "_")}["{_text(b.name)}"]')
        for cid in b.components:
            comp = next((c for c in model.components if c.id == cid), None)
            if comp and cid not in placed:
                lines.append(f"    {_node(comp)}")
                placed.add(cid)
        lines.append("  end")
    for c in model.components:
        if c.id not in placed:
            lines.append(f"  {_node(c)}")
    risky = []
    for i, f in enumerate(model.flows):
        warn = []
        if f.authenticated is False:
            warn.append("no auth")
        if f.encrypted is False:
            warn.append("unencrypted")
        label = _text(f.label) + (f" ({f.protocol})" if f.protocol else "") + (" ⚠ " + ", ".join(warn) if warn else "")
        lines.append(f'  {f.source.replace("-", "_")} -->|"{label}"| {f.target.replace("-", "_")}')
        if warn:
            risky.append(str(i))
    if risky:
        lines.append(f"  linkStyle {','.join(risky)} stroke:#d33,stroke-width:2px")
    return "\n".join(lines)
