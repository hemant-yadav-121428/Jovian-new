# VAPT review: are we testing applications the right way?

Written 2026-12-17. Scope: the four engines (SAST, SCA, DAST, threat modeling) and how they add up to
vulnerability assessment and penetration testing (VAPT). Account features are out of scope here.
Industry figures below come from 2026 public sources; vendor numbers are marked as vendor claims.

## 1. Short answer

- **Vulnerability assessment (the "VA"): yes, done the right way, at the level of a good open-source stack.**
  Each engine uses a proven scanner (OpenGrep + gitleaks, Trivy, ZAP + nuclei), findings are normalized,
  deduplicated, tracked over time (new / fixed / reopened) and enriched (EPSS, CISA KEV, AI triage).
- **Penetration testing (the "PT"): not yet.** A pentest *proves* issues by exploiting them, chains them,
  and tests business logic (who can see whose data). We report what scanners *suspect*; only the AI triage
  and active DAST come close to proof. Calling the product "VAPT" today oversells the PT half.
- **Accuracy: unknown, because we don't measure it.** We have good anecdotes (NodeGoat, Juice Shop, DVPWA)
  but no precision/recall numbers. Every serious vendor is judged on these numbers; we can't claim
  "accurate" or prove that a change made things better without them.

## 2. What's still open per engine

| Engine | Done | Still open (most important first) |
|---|---|---|
| **SAST** | OpenGrep rules + gitleaks secrets; noise control; stable identity; AI triage (verdict, reason, fix) | Accuracy benchmark; cross-file taint (open-source engine mostly tracks data within one file); AI reviews only the top 10–50 issues; nothing finds **logic flaws** (IDOR, missing authorization); PR/diff mode; rules licence before selling |
| **SCA** | Trivy over lockfiles; CycloneDX SBOM; EPSS + KEV; fix versions | **Reachability** (is the vulnerable code actually used?); **malicious packages**; licence policy; repos without lockfiles; container images; alert on new CVEs without rescanning |
| **DAST** | ZAP + nuclei; passive/active; domain verification; browser crawl; one-time auth headers | **Proof of exploit** for findings; **API scanning** from OpenAPI/GraphQL; real **login flows** (forms, OAuth, token refresh); one ZAP shared by all scans; no business-logic testing |
| **Threat model** | AI model from code; STRIDE catalogue (28 types); versioned and editable; Mermaid diagram | **Link threats to findings** (proved / mitigated); security requirements and test cases; design-time modeling from docs; per-PR change review; privacy (LINDDUN) and AI-app (OWASP LLM Top 10) threats; fact-checks (it called NodeGoat's MongoDB traffic "SQL") |
| **Across all four** | One findings model, filters, exports, trend | **Correlation** into one risk-ranked list; consistent severity (CVSS 4.0); evidence and reproduction steps in reports; **retest** workflow; mapping to OWASP Top 10 / ASVS / WSTG |

## 3. How the industry does it, and which approach wins

| Area | Leading approaches (2026) | Best approach | Where we stand |
|---|---|---|---|
| **SAST** | Deterministic engines (CodeQL, Semgrep Pro, Checkmarx, Snyk Code); "AI-native" tools (Corgea, ZeroPath and others) using an LLM to find and filter issues | **Engine + LLM filter.** In a January 2026 study on the OWASP Benchmark, even the best engine (CodeQL) flagged 68% of the *safe* test cases, and adding LLM agents on top cut the false-positive rate from over 92% to 6.3% in the best setup. The LLM only judges what the engine found, so logic flaws need a separate review pass. | **Right architecture already** (engine + AI triage). Gaps: no measurement, limited AI coverage, no logic-flaw pass. |
| **SCA** | Reachability (Endor Labs is seen as the leader; Snyk and Semgrep Supply Chain for fewer languages); malicious-package detection (Socket); EPSS/KEV | **CVE data + reachability + malicious-package detection.** Vendors claim reachability cuts noise by 90%+ (vendor figures). | Good base and EPSS/KEV already; missing reachability and malicious packages. |
| **DAST** | Invicti "proof-based scanning" (confirms an issue by safely exploiting it); StackHawk API-first in CI; Burp Suite as the manual standard | **Proof plus API-first plus authenticated scanning.** Every tool reviewed fails at business logic, and coverage of undocumented APIs is partial everywhere. | Solid open-source base (same ZAP many tools wrap); missing proof, API import, login flows. |
| **Pentest (the PT)** | Human pentesters with Burp; AI pentest agents (XBOW and many others) on public benchmarks | **Human-led, AI-assisted, every exploit validated.** Agent scores are mostly self-reported and swing a lot with the harness, so the industry pattern is: agents find and try, proof is checked, humans sign off. | Not present. A later, carefully scoped module. |
| **Threat modeling** | ThreatModeler (bought IriusRisk; combined platform "Nexus"); threat-model-as-code (Threagile, OWASP pytm); AI tools reviewing each PR | **Continuous and linked:** model as code, a delta review on each meaningful change, requirements and tests generated from threats. | Unusual strength: AI builds the model from code, which most tools don't. Missing: links to findings, requirements and tests, PR deltas. |
| **Putting it together (ASPM)** | Apiiro (risk graph), OX Security (exposure-based), Aikido (own scanners + dedupe; claims 95% fewer alerts, vendor figure) | **Correlate and rank:** dedupe across engines, then rank by severity × exploit likelihood × reachability × exposure, with a short reason. | Shared model and EPSS/KEV in place; no correlation yet. **This is the main win of having all four engines in one product.** |

**Overall:** the best products don't win on a better scanner. They win by **proving** issues (proof-based DAST,
reachability, exploit validation) and **ranking** them (correlation). Our architecture (open-source engines,
one findings model, AI as a filter rather than the source of truth) matches that. What's missing is the
proof and the ranking.

## 4. Recommended improvements, in order

### Step 1: Measure accuracy first (everything else depends on it)
- Expected-findings lists ("ground truth") for Juice Shop, NodeGoat, DVPWA, WebGoat and the OWASP Benchmark,
  plus known-vulnerable dependency manifests.
- A harness that runs each engine and reports **precision** (how many of our findings are real) and
  **recall** (how many real issues we found), per engine and per vulnerability class.
- Run it nightly and before any rule, prompt or model change; fail the run on a drop.
- Count triage feedback ("false positive", "accepted risk") as a live accuracy signal.

### Step 2: One "fix these first" list (correlation)
- Merge the same issue seen by several engines. For example, SAST SQL injection in `routes/search.js` plus
  DAST SQL injection on `/rest/products/search`: one issue marked **confirmed by DAST**.
- Risk score = severity × exploit likelihood (EPSS, KEV) × reachability × exposure (internet-facing,
  confirmed by DAST), each with a one-line reason.
- Use CVSS 4.0 vectors where we can, so severity means the same thing across engines.

### Step 3: Make DAST prove things
- **Validation pass:** for injection-type findings, re-send a safe confirming payload (a time-delay check for
  SQL injection, a unique reflected marker for XSS) and attach the request and response as evidence. Mark the
  issue **proved** or **unconfirmed**.
- **API scanning:** import OpenAPI and GraphQL definitions so endpoints the crawler can't see get tested.
- **Real logins:** form, token and OAuth login with a check that the session stays valid during the scan.
- One ZAP per scan, so scans don't share state or wait for each other.

### Step 4: Make SCA say what matters
- **Reachability:** Go via `govulncheck` (call-level, official); JavaScript and Python start at import
  level ("the vulnerable package is imported by your code"), then function level for the top advisories.
- **Malicious packages:** check OpenSSF malicious-package advisories (OSV `MAL-` entries).
- Licence detection with a per-project policy; container image scanning (Trivy already supports it).
- Re-check stored SBOMs when new CVEs appear, without a rescan.

### Step 5: Find logic flaws, guided by the threat model
- An AI review pass over **routes and authorization checks** (who can read or change what), driven by the
  threat model's data flows. This is where IDOR, missing access control and mass assignment live, and
  where scanners are weakest.
- Treat its output as "suspected, needs proof", never as a confirmed finding; feed it into DAST validation
  where possible.

### Step 6: Close the threat-model loop
- Link each threat to the findings that prove or contradict it; show threats as **open / evidence found /
  mitigated**.
- Generate security requirements (mapped to OWASP ASVS) and test cases from threats; check them on later
  scans.
- Fact-check the model against what we already know: databases and frameworks from the SBOM, endpoints
  from DAST.
- Add LINDDUN (privacy) and OWASP LLM Top 10 threats where they apply.

### Step 7: Reports that read like a VAPT report
- Executive summary, scope and method (which engines, modes, dates), standard references (OWASP Top 10,
  ASVS, WSTG test IDs, CWE), and for each issue: evidence, reproduction steps, fix and **retest status**.
- A **retest** button: re-run only what's needed to confirm a fix.

### Later: AI-assisted penetration testing
An agent that tries to exploit suspected issues inside a strictly verified scope, with rate limits, a kill
switch, a full action log and human sign-off. Only after steps 1–3 exist, so its results can be measured
and proved like everything else.

## 5. Measured baseline (2026-12-17, step 1 done)

The benchmark (`services/platform/benchmarks`, run with `python -m jovian.benchmark`) gave these first numbers.
They are now the baseline CI checks against every night.

| Suite | What it measures | Result |
|---|---|---|
| OWASP Benchmark (Java, 2,740 labelled cases) | SAST, product defaults | **score 32.6%**, recall 71.0%, precision 68.0% |
| same, low-confidence rules kept | SAST, noise filter off | **score 49.8%**, recall 90.1%, precision 71.4% |
| NodeGoat, labelled by hand | SAST | recall **45.5%** (10 of 22), precision **52.6%** |
| NodeGoat AI triage (16 code findings) | AI filter | removed **all 9** false positives, dismissed **0** real issues |
| OWASP AI triage (40-finding sample) | AI filter | removed 28% of false positives, dismissed 0 real issues |
| SCA fixture (Python + npm) | SCA | **8 of 8** advisories found, 0 of 2 version-range traps reported |
| NodeGoat threat model | Threat model (AI) | **10 of 15** expected threats, all 8 generated threats relevant |
| Juice Shop, passive 5 min | DAST | recall **40%** (2 of 5), precision 67% |

What the numbers say, and what to change:
1. **Our SAST noise filter costs more than it saves on the Benchmark.** Dropping low-confidence matches
   zeroes weak randomness and insecure-cookie detection (rules exist, filter hides them); keeping them adds
   17 points. Only SQL injection gets noisier. Next: decide per rule/category from benchmark data instead
   of one blanket filter, and confirm on real-app suites before changing the default.
2. **SAST misses on NodeGoat** are the textbook issues open rules don't cover: MongoDB `$where` injection,
   SSRF via `needle.get`, ReDoS, log injection, template autoescape turned off, placeholder secrets in
   config, and all logic flaws (IDOR, plaintext passwords, unprotected admin route). These are the first
   targets for our own rules (which also solves the rules-licence issue in §8.2) and for step 5.
3. **AI triage is a safe, strong filter:** on 56 judged findings it never dismissed a real issue. It is
   reasonable to hide "AI: false positive" findings by default (still one click away).
4. **DAST budget split is wrong:** in a 5-minute passive scan the crawl used almost all the time and nuclei
   hit the limit, missing `/metrics`, `/ftp` and `/api-docs`. Reserve a share of the time for nuclei.
5. **Threat catalogue gaps:** no threat type for CSRF or open redirect; the model also missed weak password
   storage, log injection and ReDoS. Add the types; check the prompt on these.
6. **Labels to add next:** four DAST findings (missing X-Content-Type-Options and anti-clickjacking headers,
   private IP and timestamp disclosure) need a confident label; more real-app suites (Juice Shop SAST, DVPWA).

### After the quick wins (same day)

| Suite | Before | After | What changed |
|---|---|---|---|
| OWASP Benchmark, defaults | score 32.6%, recall 71%, precision 68% | **score 50.8%, recall 89%, precision 72.7%** | low-confidence rules kept only where proven precise (`LOW_CONFIDENCE_KEEP`) |
| NodeGoat SAST | recall 45.5%, precision 52.6% | **recall 77.3%, precision 66.7%** | 6 own rules (`jovian/scanners/rules`): MongoDB `$where`, SSRF, ReDoS, log injection, autoescape off, config secrets |
| NodeGoat AI triage | removed all false positives, lost 0 | same on the larger set (19 findings) | — |
| NodeGoat threat model | 10 of 15 | **12 of 15** (+1 real threat found and labelled) | XSS, CSRF, open-redirect, password-storage threat types |
| Juice Shop DAST, passive 5 min | 2 of 5, precision 67% | **3 of 5, precision 75%** (finds `/metrics`) | nuclei runs first on a fresh target with up to 40% of the time (at least 150 s); stopped gracefully so partial results survive |

Notes:
- Evidence for the rule policy comes from `tools/rule_evidence.py` (per-rule real/false hits on the
  Benchmark): weak-random 218/0 and cookie-missing-secure-flag 36/0 are kept; jdbc-sqli 97/81 stays filtered.
- DAST: just giving nuclei more time wasn't enough. Three causes, all fixed:
  - Right after ZAP's crawl, Juice Shop answered slowly enough that nuclei gave up on the host after
    30 errors. Alone, it found 12 matches in about 100 s. Now nuclei runs first, and its host-error limit
    is raised.
  - At the time limit nuclei was killed outright, which lost its buffered results file. It now gets
    SIGINT and 15 s to write its results.
  - The tool runner piped stderr without reading it, which can stall a chatty tool. stderr now goes to a
    temp file.
  `/api-docs` is reported by nuclei as informational (shown only with informational findings on), and no
  template covers `/ftp` listings (candidates for our own nuclei templates).
- Threat modeling still misses CSRF and open redirect: the model sees the architecture, not the code, so
  "CSRF protection switched off" is invisible to it. That moves to the logic-flaw review (step 5).
- Hard-coded credential findings from code rules now store a masked value and a hash (like gitleaks
  findings), and are never sent to the AI. Existing such findings get a new identity once (shown as one
  fixed + one new on the next scan).
- "AI judged false alarm" findings are hidden by default in the findings list (toggle shows the count).

## 5b. Step 2 done: the "fix these first" list (2026-12-18)

- **Where:**
  - "Fix first" tab
  - top 5 on the overview
  - top 15 in the PDF/HTML report
  - API: `GET /projects/{id}/priorities`
- **Score (0–100), with one line per reason.** Each line raises (▲) or lowers (▼) the score, or only
  explains it:
  - **Severity:** the badge's severity, with CVSS shown.
  - **Known exploitation:** CISA KEV +30; used in ransomware +5.
  - **Exploit likelihood (EPSS):** ≥50% → +15; ≥10% → +8; under 1% → −8.
  - **Fix:** fixed version available, or none published yet (−3).
  - **Dependency:** indirect −6.
  - **Code findings:** user input traced to the line (data flow) +10; rule confidence ±; AI verdict +8 / −30.
  - **Location:** test or example code −15; third-party or minified code −15.
  - **Website findings:** seen on the running app +8.
  - **Confirmed by another engine:** +20.
- **Merged into one issue when it's one piece of work:**
  - **All CVEs in one package@version.** The issue shows the lowest upgrade that fixes them all and flags
    major-version jumps.
  - **The same code rule in one file.**
  - **The same website check across URLs.**
  - **A code finding and a website finding of the same weakness family** (SQL injection, XSS, path
    traversal, SSRF…), where the URL's path matches the file. Shown as "Confirmed on the running app". Same
    family without a route match is only noted, not merged.
  - **A dependency CVE that nuclei also detects on the running app.**
- **Threat-model threats** get +10 when a code or website finding of the same kind exists. Library CVEs
  don't count: they are a different flaw. Threats with nothing behind them get −10 as "design-level: review
  the design".
- **Effect on real projects:**
  - NodeGoat: 96 open findings become 36 issues.
  - Juice Shop: 144 open findings become 54 issues. Top issue: one Vite upgrade fixes 7 CVEs, one of them
    known exploited.
- **Still open:**
  - Reachability (step 4).
  - Per-project asset criticality.
  - CVSS 4.0.
  - Matching code to routes from route definitions rather than file names.

## 5c. Step 3 done: website scans that prove issues (2026-12-21)

- **Proof of exploit.** When ZAP's active scanner confirms an issue, Jovian fetches the exact request it
  sent and the response that proved it, and attaches them to the finding as **proof**. The finding is
  marked **proved**; an active-scan finding we couldn't capture a confirming exchange for is **unconfirmed**.
  - Redaction runs first (`jovian/dast/proof.py`): Authorization, Cookie, API-key headers and Set-Cookie
    are replaced with `[redacted]`, so the scan's login is never stored or shown. The attack payload and
    the response that confirms the bug are kept. Verified against real ZAP: the payload shows, the auth
    header and cookie don't.
  - This is the flagship of a VAPT report — "here's the request, here's the response, this is real" — and
    it feeds the priority list: a proved finding outranks an unconfirmed one.
- **API scanning.** An OpenAPI/Swagger URL or a GraphQL endpoint is imported into ZAP, so endpoints a
  crawler can't discover (especially in single-page apps and B2B APIs) still get tested. The definition
  must be on the same verified host as the target. Verified: ZAP imported our own OpenAPI and learned 49
  endpoints it would otherwise never see.
- **Login check.** With a login header and a "logged-in" indicator (text or regex), the scan confirms the
  session is actually valid before spending its time, and records the result. A scan that silently ran
  logged-out finds almost nothing — this catches that.
- **Still missing** (noted in the plan, step 3a): a dedicated ZAP container per scan (infra), full
  form/OAuth login *flows*, and a safe confirming re-check for passive/nuclei injection findings.

## 5d. Step 4 done: dependency scanning that says what matters (2026-12-21)

The dependency scan used to be a flat list of CVEs. Now it adds the context that decides whether a CVE
matters, and catches risks a CVE feed misses. New package `jovian/sca/`.

- **Malicious packages.** Every package in the tree is checked against OSV, which publishes `MAL-`
  advisories for malware (typosquats, hijacked releases, cryptominers) that Trivy's CVE database doesn't
  carry. A hit is a **critical** finding and goes to the very top of the "fix first" list. Verified
  against OSV: `electron-native-notify@1.1.6` → `MAL-2025-19452`.
- **Reachability (import-level).** A lockfile pins hundreds of packages; most are pulled in indirectly and
  many are never used. We answer the cheap, high-value question: does your own code import this package?
  npm is confident (the import name equals the package name), so an unused vulnerable package is marked
  **not imported** and ranked down; Python confirms a hit but stays **unknown** on a miss because the
  import name often differs. Full call-graph/function-level reachability is the follow-up.
- **Licence policy.** A project can deny licence categories (a copyleft preset) or specific SPDX ids;
  Trivy's licence scanner then flags each dependency that breaks the policy, with severity from the
  licence category. Off by default (licences are just listed).
- **SBOM re-check.** New CVEs and malicious-package advisories appear daily. The re-check re-queries OSV
  against the last scan's SBOM and reports anything new **without re-cloning** — so a project learns it's
  newly affected between scans. On-demand today (settings tab); a scheduled alert is the follow-up.
- **Ranking.** Malicious ≫ everything; a package your code imports outranks one it doesn't; this stacks
  with the direct/indirect and EPSS/KEV signals from steps 1–2.
- **Still missing** (plan step 4a): function-level reachability and govulncheck for Go, container-image
  scanning, and a scheduled background re-check.

## 5e. Step 5 done: logic-flaw review (2026-12-21)

Scanners find what has a shape — injection, weak crypto, known CVEs. They can't tell whether a handler
that loads a record checks you're allowed to see it, or whether an update lets you set your own `isAdmin`.
Those are the bugs that actually get apps breached, and they're invisible to pattern matching. New engine
`logic` (`jovian/logic_review/`) adds an AI reviewer for them.

- **What it looks for:** object-level authorization (IDOR/BOLA), function-level authorization, mass
  assignment, CSRF, open redirects, broken authentication / password reset / session handling, privilege
  escalation, missing rate limits, sensitive data in responses, and business-logic bypasses. It is
  explicitly told **not** to report injection, XSS, weak crypto or secrets — the other engines own those,
  so the two don't fight.
- **Guided by the threat model.** The latest model's relevant threats (access control, CSRF, redirect,
  mass assignment…) are handed to the review as hints to confirm or rule out. This closes the gap from
  step 1: the threat model sees the architecture, not the code, so it couldn't tell whether CSRF
  protection was actually off or a redirect was actually unvalidated — the code review can.
- **Honest about certainty.** Every finding is **suspected**, with a confidence — a lead for a human, not
  a proven bug. It ranks just below a scanner hit. Output is validated against a fixed catalogue (wrong
  types and invented file paths are dropped), and code is fenced as untrusted data with secrets redacted
  before the model sees it.
- **Still missing** (plan step 5a): auto-confirming a suspected flaw (e.g. via the DAST proof flow),
  linking each finding to the threat and element it confirms, and data-flow to cut false positives.

## 6. Things not to do
- Don't add more scanners or areas (IaC, cloud, mobile) before the four engines are measured and ranked;
  breadth without accuracy is what makes alert-heavy tools unpopular.
- Don't let the AI create findings on its own authority; it filters, explains and suggests, and proof
  comes from evidence.
- Don't quote vendor accuracy numbers as targets; set our own from the benchmark.

## Sources
- [Sifting the Noise: LLM agents in vulnerability false-positive filtering (arXiv, 2026)](https://arxiv.org/html/2601.22952v2)
- [13 Best SAST Tools in 2026 (Corgea, vendor)](https://corgea.com/learn/best-sast-tools)
- [SAST false positives 2026: what the evidence shows](https://www.cloudspress.com/sast-false-positives/)
- [Endor Labs alternatives (reachability)](https://appsecsanta.com/sca-tools/endor-labs-alternatives)
- [Top 5 SCA tools 2026](https://guptadeepak.com/tools/top-5-sca-tools-2026/)
- [Best AI code security tools 2026](https://nomadlab.cc/blog/2026/05/best-ai-code-security-tools-2026-snyk-semgrep-endor-labs-socket-aikido)
- [DAST tools: Burp vs ZAP vs Invicti vs StackHawk (2026)](https://tech-insider.org/dast-tools-burp-suite-vs-owasp-zap-vs-invicti-vs-stackhawk-2026/)
- [DAST tools compared 2026 (StackHawk, vendor)](https://www.stackhawk.com/blog/dynamic-application-security-testing-tools-comparison/)
- [AI pentesting agents 2026](https://appsecsanta.com/research/ai-pentesting-agents-2026)
- [Baselines before architecture: coding agents for pentesting (arXiv)](https://arxiv.org/abs/2607.13085)
- [After ThreatModeler bought IriusRisk (2026)](https://iancloud.ai/blog/enterprise-threat-modeling-vendor-decision-post-consolidation-2026)
- [Best threat modeling tools (SecureFlag, 2026)](https://blog.secureflag.com/2026/10/13/best-threat-modeling-tools/)
- [ASPM explained (OX Security, vendor)](https://www.ox.security/blog/application-security-posture-management-aspm/)
- [Top ASPM tools 2026 (Aikido, vendor)](https://www.aikido.dev/blog/top-7-aspm-tools)
- [ASPM tools: correlate SAST, SCA and DAST](https://www.securecoding.com/application-security/aspm-tools/)
