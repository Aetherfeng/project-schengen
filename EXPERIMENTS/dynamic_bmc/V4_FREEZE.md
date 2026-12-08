# Dynamic BMC v4 freeze

The semantic source is Git commit `0f935c40315450ce2f82222a88a255a9305fbad9`. The archival review and corpus are pinned at `96a83c6588f4f6c9460ca777eee422bdc7f06cac`. The version-label patch preserves transition logic, solver constraints, search budgets and the raw result set. This is an exploratory dynamic-engine freeze distinct from the approved v1.0 and v1.1 probe releases.

## Reproduction

Use Python 3.12.16 and `z3-solver==4.15.4.0` for the Windows reproduction environment. Use an isolated environment and a Git checkout with LF preserved for hash verification. The older independent-review environment record describes Debian 12/aarch64, Python 3.11.2 and the same Z3 package. It is evidence about that review environment, with no basis to impute every platform detail to Round 11.

```sh
python -m pip install z3-solver==4.15.4.0
python -B MODEL/exploratory/dynamic_bmc/run_dynamic_bmc.py --max-depth 6 --max-per-bucket 10 --timeout-ms 15000 --out-dir /path/to/new/output
```

The default CEGAR attempt caps are 120 for depths 1–3 and 200 for depths 4–6. The archived corpus uses 78 state fields, 12 actions, 49 physical jurisdictions and an external sentinel. Depths 1–6 are bounded. Search order, timings, witness IDs and outcomes at resource limits can vary across runtimes. Apply the frozen trace register to the archived corpus only. To repeat Round 11, run its original harness from a disposable LF checkout of the archival review commit. The harness targets the stored corpus, independently of regenerating the full solver search.

## Publication boundary

The frozen 17 longer trajectories consist of **5 Round 11 priority survivors, 1 weakly motivated trajectory and 11 exclusions**. The five include legal caveats and are subject to the separate [legal acceptance](../../LEGAL/V4_PRIORITY_TRACE_ACCEPTANCE.md). The weak trace is `BMC_K4_ADMIN__07`. The [machine-readable disposition register](V4_TRACE_DISPOSITION.csv) leaves every current trace ineligible for formal findings. The raw manifest, traces and internal replay are diagnostic evidence. Row labels apply to this exact corpus and version.

Review findings, scripts, and checksums are preserved in [Round 11](../../INDEPENDENT_REVIEW/stage2_adversarial/round11_dynamic_bmc_closure/ROUND11_REPORT.md). The 37/37 internal minimality figure uses the engine’s predicate. Round 11 extended reductions found two further reductions within those 37. The freeze treats all eight DSP-045 subissues as open, with affected trajectories excluded from formal findings.

| Subissue | Finding | Evidence and containment |
| --- | --- | --- |
| ATK-37A | Carrier mode 0 and missing independent over-90-day check misclassify refusal | SAT. Exclude impacted traces including K3_LEGAL__02, K4_LEGAL__02 and K6_LEGAL__03 from formal conclusions. |
| ATK-37B | Changing initial origin exposes a shorter path | SAT. K4_LEGAL__02 reduces to K3_LEGAL__02. |
| ATK-37C | Dropping a gateway detour exposes shorter paths | SAT. K4_ADMIN__05 reduces to depth 3 or 1. |
| ATK-37D | Provisional-document checks flag refusal and stranding on an unchecked internal crossing | SAT. Exclude K4_ADMIN__01 and K4_LEGAL__05. |
| ATK-37E | Lawful and adverse refusal flags can fire together | SAT. Five affected corpus IDs are listed in Round 11, including excluded K4_ADMIN__03, K5_ADMIN__02. |
| ATK-37F | Prior unlawful activity masks a data error outside Schengen | SAT. Exclude K4_ADMIN__04. |
| ATK-37G | Direct non-transit itinerary classified as blockage at a transit hub | Round 11 trace analysis. Exclude K4_LEGAL__03 and K4_LEGAL__04. |
| ATK-37H | A first application in FR-OR behaves as a metropolitan travel credential | Round 11 trace analysis. Exclude K5_ADMIN__01. |

## Verification commands

```sh
python -B EXPERIMENTS/dynamic_bmc/verify_v4_freeze.py
python -B INDEPENDENT_REVIEW/stage2_adversarial/round11_dynamic_bmc_closure/round11_harness.py
```

The publication check ties the CSV to the exact 17 Round 11 rows and frozen corpus, and checks that no excluded ID appears in the master report. The unmodified Round 11 harness was rerun against the pinned archival checkout on Windows 11 build 26300 (AMD64), Python 3.12.16, and Z3 4.15.4. It reproduced zero replay failures on 93 archived traces, two extended reductions, the expected results of the six executable ATK-37A–F probes, and 7/7 approved file checksums for each approved version. G and H remain trace-analysis findings.

The fresh depth-1–6 solver run on that Windows environment completed in 126.9654 seconds, with 2,342 solver checks, 2,335 raw SAT candidates, 2,243 rejected candidates, 92 accepted traces, 7 UNSAT and 0 UNKNOWN. All 92 fresh traces replayed. The archived run recorded 93 accepted traces and 2,346 checks. Several category/depth buckets differed between the runs, including one fresh depth-6 data-error trace versus zero in the archive. This verifies the executable workflow and replay, with different enumeration results. The fresh run was kept separate from the frozen corpus. The exact source of the enumeration difference was not isolated.
