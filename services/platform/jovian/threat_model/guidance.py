"""What to do with each kind of threat: which scan can see it, what to require, and how to test it.

Requirement ids are from OWASP ASVS 5.0.0 (checked against the official list by a test; the wording here is
ours, the standard is at https://github.com/OWASP/ASVS). Test cases are for the project's own test environment.
"""
from dataclasses import dataclass

ASVS_VERSION = "5.0.0"

# ASVS id -> (level, short wording of ours)
ASVS: dict[str, tuple[int, str]] = {
    "V1.2.1": (1, "Encode output for the place it is used in (HTML, attribute, header)"),
    "V1.2.4": (1, "Use parameterized queries for every database call, NoSQL included"),
    "V1.2.5": (1, "Never build operating-system commands from input"),
    "V1.3.2": (1, "Don't use eval() or other dynamic code execution on input"),
    "V1.3.6": (2, "Only make server-side requests to an allowlist of destinations"),
    "V1.5.2": (2, "Restrict what untrusted data can be deserialized into"),
    "V2.2.1": (1, "Validate input against what the business expects"),
    "V2.4.1": (2, "Limit how often costly or sensitive functions can be called"),
    "V3.4.3": (2, "Send a Content-Security-Policy"),
    "V3.4.4": (2, "Send X-Content-Type-Options: nosniff"),
    "V3.5.1": (1, "Check that state-changing requests really come from your own site"),
    "V3.7.2": (2, "Only redirect to other sites that are on an allowlist"),
    "V6.3.1": (1, "Protect login against password guessing and credential stuffing"),
    "V7.2.1": (1, "Verify the session on the server for every request"),
    "V7.2.4": (1, "Create a new session token at login"),
    "V7.4.1": (1, "Make a session unusable after logout or expiry"),
    "V8.2.1": (1, "Allow each function only to users with explicit permission"),
    "V8.2.2": (1, "Check permission on each data item, not only on the page"),
    "V8.2.3": (2, "Restrict which fields a user can read and change"),
    "V8.3.1": (1, "Enforce permissions on the server, never only in the browser"),
    "V11.4.2": (2, "Store passwords with a slow, salted password-hashing function"),
    "V12.2.1": (1, "Use TLS for all outside traffic, with no fallback"),
    "V12.3.1": (2, "Use TLS for connections between services and to databases"),
    "V13.2.1": (2, "Authenticate connections between backend services"),
    "V13.3.1": (2, "Keep secrets in a secret store, not in code"),
    "V13.4.2": (2, "Turn debug modes off in production"),
    "V14.2.4": (2, "Apply the documented protection (encryption, retention, access) to sensitive data"),
    "V15.1.2": (2, "Keep an inventory (SBOM) of third-party components"),
    "V15.2.1": (1, "Update vulnerable components within the agreed time"),
    "V15.3.1": (1, "Return only the fields the caller needs"),
    "V15.3.3": (2, "Allow only listed fields to be set from a request"),
    "V16.3.1": (2, "Log every login attempt, successful or not"),
    "V16.3.2": (2, "Log refused access attempts"),
    "V16.4.1": (2, "Encode data before writing it to a log"),
    "V16.4.2": (2, "Protect logs from being read or changed"),
    "V16.5.1": (2, "Show a generic error; keep the details in the server log"),
}


@dataclass(frozen=True)
class Guidance:
    asvs: tuple[str, ...]
    test: str
    # CWE numbers that make a finding evidence for this threat. Kept narrow: a loose match would "confirm" too much.
    cwes: frozenset[int] = frozenset()
    # Scans whose silence means something, i.e. that really look for this kind of issue ("dast_active" = only an
    # active website scan). Other scans can still turn up evidence. Empty = a person has to check. The code scan
    # (sast) isn't listed for access control: on NodeGoat it found none of the labelled flaws of that kind.
    seen_by: frozenset[str] = frozenset()


def _g(asvs: str, test: str, cwes: tuple[int, ...] = (), seen_by: str = "") -> Guidance:
    return Guidance(tuple(asvs.split()), test, frozenset(cwes), frozenset(seen_by.split()))


_TWO_USERS = "Sign in as user A and note the id of one of A's records. "
GUIDANCE: dict[str, Guidance] = {
    "missing-authentication": _g("V7.2.1 V13.2.1", "Call each endpoint, and each backend service, without signing in. "
                                 "Every one that isn't public must refuse.", (306,), "logic"),
    "weak-authentication": _g("V6.3.1", "Try many wrong passwords for one test account. Attempts must be slowed or blocked, "
                              "and the message must not reveal whether the account exists.", (287, 307, 521, 640),
                              "logic"),
    "credential-theft": _g("V6.3.1 V12.2.1", "Follow a login in the browser's network view. The password must travel only over "
                           "HTTPS, in the request body, and never appear in a URL or a log.", (522, 523), ""),
    "session-hijacking": _g("V7.2.4 V7.4.1", "Compare the session cookie before and after login: it must change. Log out and "
                            "reuse the old cookie: it must be refused. Check HttpOnly, Secure and SameSite.",
                            (384, 613, 614, 1004, 1275, 598), "logic"),
    "service-impersonation": _g("V13.2.1 V12.3.1", "From another container, connect to each internal service without credentials. "
                                "It must refuse, and clients must reject a certificate they don't trust.", (290, 295),
                                ""),
    "cross-site-request-forgery": _g("V3.5.1", "While signed in, submit a copy of a state-changing form from a page on another "
                                     "origin. The server must refuse it.", (352,), "logic"),
    "open-redirect": _g("V3.7.2", "Put a harmless outside address in every redirect parameter. The app must stay on its own site "
                        "or use an allowlist.", (601,), "sast logic dast_active"),
    "injection": _g("V1.2.4 V1.2.5 V1.3.2", "Review every query, command and eval that includes input, and run an active website "
                    "scan on a test environment. Special characters must be treated as plain data.",
                    (74, 77, 78, 89, 90, 94, 95, 564, 643, 917, 943), "sast dast_active"),
    "cross-site-scripting": _g("V1.2.1 V3.4.3", "Save text containing HTML in every field that is shown again. It must appear as "
                               "text and never be rendered.", (79, 80, 83, 87), "sast dast_active"),
    "unvalidated-input": _g("V2.2.1", "Send wrong types, negative numbers, very long values and missing fields. The server must "
                            "refuse them, not only the form.", (20, 1284), ""),
    "data-tampering-in-transit": _g("V12.2.1 V12.3.1", "Open the site over http://. It must redirect to HTTPS, and internal "
                                    "connections must use TLS too.", (), ""),
    "insecure-deserialization": _g("V1.5.2", "Find every place that deserializes input. Unexpected types must be refused.",
                                   (502,), "sast dast_active"),
    "mass-assignment": _g("V15.3.3 V8.2.3", "Add fields such as role, isAdmin or owner to an update request for a test user. They "
                          "must be ignored or refused.", (915,), "logic"),
    "supply-chain-compromise": _g("V15.1.2 V15.2.1", "Run a dependency scan. No malicious package may be present, and vulnerable "
                                  "ones must have an upgrade date.", (506, 829, 1357), "sca"),
    "insufficient-logging": _g("V16.3.1 V16.3.2", "Fail a login and request a forbidden page. Both must be in the log with time, "
                               "user and address.", (778,), ""),
    "log-tampering": _g("V16.4.1 V16.4.2", "Send a line break in a value that gets logged. It must not create a new log line, and "
                        "the app must not be able to rewrite old entries.", (117,), "sast"),
    "missing-audit-trail": _g("V16.3.1 V16.3.2", "Change another user's data as an admin. The log must show who changed what, "
                              "and when.", (778,), ""),
    "sensitive-data-exposure": _g("V15.3.1 V14.2.4", "Read the raw API responses, not just the page. They must not contain fields "
                                  "the user doesn't need.", (213, 312, 359, 538), "logic"),
    "unencrypted-transit": _g("V12.2.1 V12.3.1", "List every connection, including the database and queues. Each must use TLS.",
                              (), ""),
    "unencrypted-at-rest": _g("V14.2.4", "Open the database and backups directly. Sensitive fields must not be readable.",
                              (311, 312, 313), ""),
    "secrets-exposure": _g("V13.3.1", "Scan the code and its history for keys. Any key found must be revoked, not only deleted.",
                           (259, 321, 798), "sast"),
    "weak-password-storage": _g("V11.4.2", "Look at the stored passwords of two test users with the same password. The values must "
                                "differ and use a slow hash.", (256, 257, 328, 759, 760, 916), "sast"),
    "verbose-errors": _g("V16.5.1 V13.4.2", "Cause an error with a malformed request. The answer must not show stack traces, "
                         "queries or versions.", (209, 210, 497, 550), "dast"),
    "insecure-direct-object-reference": _g("V8.2.2", _TWO_USERS + "Sign in as user B and request, change and delete that id. "
                                           "All three must be refused.", (639, 566), "logic"),
    "resource-exhaustion": _g("V2.4.1", "Check that size, time and rate limits exist for uploads, searches and reports, and review "
                              "regular expressions used on input.", (400, 770, 1333), ""),
    "missing-rate-limiting": _g("V2.4.1 V6.3.1", "Repeat a sensitive request quickly on a test environment. It must be slowed or "
                                "refused.", (307, 770, 799), "logic"),
    "single-point-of-failure": _g("V2.4.1", "Stop each component in a test environment and see what breaks. The app must fail "
                                  "safely and recover.", (), ""),
    "broken-access-control": _g("V8.2.1 V8.2.2 V8.3.1", "As a normal user, call every admin address directly. Each must be "
                                "refused by the server, not just hidden in the menu.",
                                (284, 285, 425, 639, 862, 863), "logic"),
    "privilege-escalation": _g("V8.2.1 V8.3.1", "As a normal user, try to change your own role and to call admin functions. Both "
                               "must be refused.", (269, 266, 862, 863, 915), "logic"),
    "remote-code-execution": _g("V1.3.2 V1.2.5 V15.2.1", "Review every eval, command and template that includes input, and "
                                "upgrade components with a known code-execution flaw.", (77, 78, 94, 95, 1336),
                                "sast dast_active"),
    "server-side-request-forgery": _g("V1.3.6", "Give every field that takes an address an internal one from your test network. "
                                      "The server must not fetch it.", (918,), "sast dast_active"),
    "security-misconfiguration": _g("V13.4.2 V3.4.3 V3.4.4", "Check debug mode, default accounts, open admin pages and security "
                                    "headers on the deployed app.", (16, 489, 693, 942, 1021), "dast"),
}
