# Agent 05B — Stage 2 Adversarial Model & Code Review Mandate

Status: READY FOR INDEPENDENT DISPATCH — NOT YET EXECUTED
Target baseline: `ffc964bba673fd2b225d9630593f0a1aba0a7d4b`
05A freeze: `INDEPENDENT_REVIEW/stage1_blind/stage1_blind_review.md`
05A SHA-256: `58611d80e4968757cfd73af04504e5ebfdb009000f184d064a857d6a06cbf734`

## Independence and write boundary

You are Agent 05B, an independent adversarial reviewer. Do not act as Agent 00 or Agent 04. Do not modify any original file under `MODEL/`, `EXPERIMENTS/`, `LEGAL/`, or `GOVERNANCE/`. Work from an isolated checkout/worktree at the exact target baseline. Write deliverables only under `INDEPENDENT_REVIEW/stage2_adversarial/`.

The Stage 1 report is frozen and may now be read. Treat its findings as hypotheses to test, not established facts. Do not assume that any reported anomaly is genuine.

## Required work packages

### 05B-1 — Independent reproduction
- Reproduce all four probes in `MODEL/exploratory/z3_exploratory_probes.py`.
- Record exact commands, Python/platform/Z3 versions, dependency installation, stdout/stderr, exit codes, and generated file hashes.
- Verify whether the checked-in manifest can be regenerated from the checked-in source.
- If reproduction fails, isolate environment/path/dependency failures from code failures.

### 05B-2 — Code and state-machine attack
- Inspect `core_kernel.py`, `schengen_oracle.py`, `z3_exploratory_probes.py`, and `run_exploratory.py`.
- Attack timestamp ordering, preconditions, state transitions, stale/default state, identifier reuse, event ordering, action provenance, and hidden assumptions.
- Search for Python/Z3 semantic mismatches and test more than the four stored witness traces.
- Construct minimal executable counterexamples. Do not patch Agent 04's files.

### 05B-3 — Legal-assumption attack
- Separate substantive legal entitlement, lawful stay basis, visa/permit validity, permission to travel, permission to re-enter, carrier boarding assessment, database status, and border decision.
- For each encoded rule, identify its exact primary-source basis, scope, exceptions, effective date, and unresolved interpretation.
- Test whether each candidate witness depends on an assumption that is not encoded, is too broad, or is contradicted by a plausible alternative interpretation.
- Keep model defects separate from legal defects and from real-world incidents.

### 05B-4 — Search-space and manifest audit
- Reconstruct every variable domain, constraint, solver call, optimization pass, control query, timeout, blocking clause, symmetry reduction, and stopping condition.
- Distinguish solver calls from concrete combinations, bounded domains from exhaustive domains, and SAT witnesses from control-query results.
- Report exact counts of SAT, UNSAT, UNKNOWN, TIMEOUT, failed runs, and unexplored domains. Do not infer exhaustive coverage from the current manifest.
- Independently test whether the manifest's reported counts and labels match the code.

### 05B-5 — Independent counterexamples and disposition
For every finding provide:
1. Finding ID and severity;
2. Exact source file and line range;
3. Minimal input/trace;
4. Reproduction command and output;
5. Whether it is a code defect, model-assumption defect, legal-interpretation dispute, reporting defect, or environment issue;
6. Impact on the original probe/result;
7. Suggested repair or additional experiment (without modifying Agent 04's originals).

Also record which probes survive, fail, or remain inconclusive after attack. A finding may be rejected, but the reason must be documented.

## Required deliverables

Create the following under this directory only:

- `01_reproduction_report.md`
- `02_code_attack_report.md`
- `03_legal_assumption_attack.md`
- `04_search_space_audit.md`
- `05_counterexamples.json` (empty array is acceptable if no counterexample survives)
- `06_environment.txt`
- `SHA256SUMS.txt`
- `FINAL_DISPOSITION.md`

## Acceptance criteria

- All four probes have a reproducible disposition.
- At least one independent test path exists beyond replaying the four stored witnesses.
- Manifest counts are traced to actual solver calls and domains.
- All findings are reproducible by another researcher.
- Original Agent 04 files remain unchanged.
- SHA-256 hashes cover every final deliverable.
- No candidate is described as a confirmed legal problem solely because Z3 returned SAT.

If the execution environment cannot be obtained, report the blocker explicitly and stop. Do not fabricate a run, a subagent launch, or an independent review.
