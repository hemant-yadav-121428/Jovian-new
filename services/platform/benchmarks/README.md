# Accuracy benchmark

Runs the real engines on code and sites with **known answers** and scores them, so we can say how
accurate Jovian is and see whether a rule, prompt, model or setting change made it better or worse.

## Suites (`suites/*.yaml`)

| Suite | Engine | Target | Ground truth |
|---|---|---|---|
| `owasp-benchmark-java` | SAST | OWASP Benchmark v1.2 (pinned commit) | 2,740 test cases, officially labelled real/safe |
| `owasp-benchmark-java-all-rules` | SAST | same, low-confidence rules kept | same (measures the noise filter) |
| `nodegoat-sast` | SAST (+ AI triage with `--ai`) | OWASP NodeGoat (pinned commit) | labelled by hand: 22 real issues, 4 false-positive traps |
| `sca-mixed` | SCA | `fixtures/sca-mixed` (old Python + npm pins) | 8 must-find advisories, 2 version-range traps |
| `nodegoat-threats` | Threat model (AI) | OWASP NodeGoat | 15 threats a reviewer would expect |
| `juice-shop-dast-passive` | DAST (lab only) | local OWASP Juice Shop | 5 known exposures, 1 trap |

## Run it (inside the platform container)

```bash
docker compose exec platform-api python -m jovian.benchmark list
docker compose exec platform-api python -m jovian.benchmark run                 # no lab, no AI (what CI runs)
docker compose exec platform-api python -m jovian.benchmark run nodegoat-sast --ai   # + AI triage check
docker compose exec platform-api python -m jovian.benchmark run --all --compare      # everything vs baseline
```

The report is printed and written to `/tmp/jovian-benchmark-report/` (`report.md`, `results.json`).
On the free Gemini tier, add `-e JOVIAN_AI_MAX_CONCURRENCY=1` to `exec` to stay under the per-minute limit.
AI answers are cached, so repeating a run costs nothing until the prompt or model changes.

CI (`.github/workflows/benchmark.yml`) runs the non-lab, non-AI suites nightly and whenever scanners,
rules or benchmark data change, and **fails if a headline score drops more than 2 points** below
`baseline.json`. After a deliberate improvement, refresh the baseline:
`python -m jovian.benchmark run --update-baseline` (then commit `baseline.json`).

## What the numbers mean

- **Recall:** share of the real issues that were found. Low recall = missed vulnerabilities.
- **Precision:** share of reported issues that are real (judged on labelled findings). Low precision = noise.
- **Strict precision:** the same, counting findings nobody has labelled yet as wrong (a floor).
- **Score (OWASP Benchmark):** per category, true-positive rate minus false-positive rate, averaged.
  0% = no better than guessing; 100% = perfect. This is the Benchmark's official scoring.
- **AI triage:** on a sample of labelled findings, the share of false positives the AI dismissed and the
  share of real issues it wrongly dismissed. Good triage removes many of the first and almost none of the second.

## Labelling (how ground truth grows)

Each item in a suite is `label: vuln` (must be found) or `label: safe` (a false-positive trap), with a
location and the CWEs that count, plus a `note` saying why. The report lists **missed** issues,
**known false positives** reported, and findings **not labelled yet**; label those next. Only label
what you're sure of; an unlabelled finding is better than a wrong label. Pin every repository to a full
commit so the answers stay true.
