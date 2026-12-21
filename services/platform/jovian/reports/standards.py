"""References for the report: which OWASP test covers a weakness, and how a reader can check a finding.

WSTG ids are from the OWASP Web Security Testing Guide v4.2, its last numbered release (a test checks them; the
development version is renumbered). ASVS ids are the ones in the threat-model guidance, which a test checks too.
"""
import re
from typing import Any

from jovian.threat_model.guidance import GUIDANCE

WSTG_VERSION = "4.2"
_CWE = re.compile(r"CWE-(\d+)", re.I)

_TESTS: dict[str, set[int]] = {
    "WSTG-INFO-05": {200, 615}, "WSTG-CONF-02": {16, 489, 693}, "WSTG-CONF-04": {530, 538, 548},
    "WSTG-CONF-05": {425}, "WSTG-CONF-07": {523},
    "WSTG-ATHN-01": {522}, "WSTG-ATHN-02": {798, 259, 1392}, "WSTG-ATHN-03": {307}, "WSTG-ATHN-04": {287, 306},
    "WSTG-ATHN-07": {521}, "WSTG-ATHN-09": {640},
    "WSTG-ATHZ-01": {22, 23, 35, 36, 73, 98}, "WSTG-ATHZ-02": {284, 285, 862, 863}, "WSTG-ATHZ-03": {269},
    "WSTG-ATHZ-04": {639, 566},
    "WSTG-SESS-02": {614, 1004, 1275}, "WSTG-SESS-03": {384}, "WSTG-SESS-04": {598}, "WSTG-SESS-05": {352},
    "WSTG-SESS-07": {613},
    "WSTG-INPV-01": {79, 80}, "WSTG-INPV-05": {89, 564, 943}, "WSTG-INPV-06": {90}, "WSTG-INPV-07": {91, 611, 776},
    "WSTG-INPV-09": {643}, "WSTG-INPV-11": {94, 95, 96}, "WSTG-INPV-12": {77, 78}, "WSTG-INPV-15": {113, 444},
    "WSTG-INPV-18": {1336}, "WSTG-INPV-19": {918},
    "WSTG-ERRH-01": {209, 210, 497, 550},
    "WSTG-CRYP-03": {311, 319}, "WSTG-CRYP-04": {326, 327, 328, 330, 338, 916},
    "WSTG-BUSL-01": {840}, "WSTG-BUSL-05": {799, 770},
    "WSTG-CLNT-04": {601}, "WSTG-CLNT-07": {264, 942}, "WSTG-CLNT-09": {1021},
}
WSTG = {cwe: test for test, cwes in _TESTS.items() for cwe in cwes}

_REQUIREMENTS: dict[str, set[int]] = {
    "V1.2.1": {79, 80}, "V1.2.4": {89, 564, 943}, "V1.2.5": {77, 78}, "V1.3.2": {94, 95, 96}, "V1.3.6": {918},
    "V1.5.2": {502}, "V2.2.1": {20}, "V2.4.1": {770, 799}, "V3.4.3": {693}, "V3.5.1": {352}, "V3.7.2": {601},
    "V6.3.1": {307}, "V7.2.1": {306}, "V7.2.4": {384}, "V7.4.1": {613}, "V8.2.1": {269, 284, 285, 862, 863},
    "V8.2.2": {639, 566}, "V11.4.2": {916}, "V12.2.1": {319}, "V13.3.1": {798, 259, 321}, "V13.4.2": {489},
    "V15.3.1": {213, 359}, "V15.3.3": {915}, "V16.4.1": {117}, "V16.5.1": {209, 210, 497, 550},
}
ASVS_FOR = {cwe: req for req, cwes in _REQUIREMENTS.items() for cwe in cwes}


def cwe_numbers(f: Any) -> list[int]:
    return list(dict.fromkeys(int(n) for c in f.cwe or [] for n in _CWE.findall(str(c))))


def references(f: Any) -> list[str]:
    """CWE, OWASP Top 10, WSTG and ASVS ids for a finding, for its reference line."""
    cwes = cwe_numbers(f)
    top10 = sorted({m.group(0) for o in f.owasp or [] if (m := re.match(r"A\d\d:\d{4}", str(o)))},
                   key=lambda t: t.split(":")[1], reverse=True)
    out = [f"CWE-{n}" for n in cwes[:3]] + [f"OWASP Top 10 {t}" for t in top10[:1]]
    if f.engine.value == "sca":  # tests and requirements are about the app's own code, not a library's flaw
        return [*out, "ASVS V15.2.1"]
    out += list(dict.fromkeys(WSTG[n] for n in cwes if n in WSTG))[:2]
    return out + [f"ASVS {r}" for r in list(dict.fromkeys(ASVS_FOR[n] for n in cwes if n in ASVS_FOR))[:2]]


# How to see which package brings a dependency in, per Trivy ecosystem.
_WHY = {"npm": "npm ls {}", "yarn": "yarn why {}", "pnpm": "pnpm why {}", "pip": "pip show {}",
        "poetry": "poetry show --tree {}", "gomod": "go mod why -m {}", "composer": "composer why {}",
        "cargo": "cargo tree -i {}"}
_PLAIN = re.compile(r"^[@A-Za-z0-9][A-Za-z0-9._/@-]*$")


def how_to_check(f: Any, source: dict | None = None) -> list[str]:
    """Steps a reader can follow to see the issue for themselves. Plain text: the caller escapes it."""
    loc, extra = f.location or {}, f.extra or {}
    kind = loc.get("kind")
    if kind == "package":
        name, version = str(loc.get("name") or ""), str(loc.get("version") or "")
        steps = [f"Open {loc.get('manifest') or 'the dependency file'} and look for {name} {version}".rstrip() + "."]
        command = _WHY.get(str(loc.get("ecosystem") or "").lower())
        if command and _PLAIN.match(name):  # names come from scanned files: never print an odd one as a command
            steps.append(f"To see what brings it in, run: {command.format(name)}")
        if extra.get("primary_url"):
            steps.append(f"Compare the version with the advisory: {extra['primary_url']}")
        return steps
    if kind == "file":
        commit = (source or {}).get("commit")
        line = f", line {loc['line_start']}" if loc.get("line_start") else ""
        version = f" (commit {commit[:12]})" if commit else ""
        steps = [f"Open {loc.get('path')}{line}{version}."]
        if extra.get("review") == "ai-logic":
            cwes = set(cwe_numbers(f))
            tests = [g.test for g in GUIDANCE.values() if g.cwes & cwes and "logic" in g.seen_by]
            steps.append("Read the handler and check whether the missing control is applied somewhere else.")
            if tests:
                steps.append(f"On a test environment: {tests[0]}")
        elif extra.get("taint_tracked"):
            steps.append("Follow the value back: the scanner traced it from the request to this line.")
        else:
            steps.append("Check that the code shown under Evidence is really used and does what the description says.")
        return steps
    if kind == "url":
        param = f", parameter {loc['parameter']}" if loc.get("parameter") else ""
        if extra.get("exchange"):
            return [f"On a test environment, send the recorded request below to {loc.get('url')}{param}.",
                    "Compare the answer with the recorded response."]
        return [f"Request {loc.get('method') or 'GET'} {loc.get('url')} and look at the response{param}, for example "
                "in the browser's network view."]
    return []
