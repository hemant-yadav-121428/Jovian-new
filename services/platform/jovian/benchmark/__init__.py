"""Accuracy benchmark: run engines on code and sites with known answers and score them.

A *suite* (``benchmarks/suites/*.yaml``) names a target (a pinned git commit, a fixture folder or a lab
website), the engine to run, and the ground truth: issues that must be found ("vuln") and known
false-positive traps that must not be reported ("safe"). Scores: recall (share of real issues found),
precision (share of reported issues that are real) and, for the OWASP Benchmark, the official
Youden score (true-positive rate minus false-positive rate). See ``python -m jovian.benchmark --help``.
"""
