# 01 — Independent Reproduction Report (Work Package 05B-1)

- **Reviewer**: Agent 05B (Independent Red Team — Stage 2)
- **Target Baseline**: `ffc964bba673fd2b225d9630593f0a1aba0a7d4b` (isolated detached git worktree `/tmp/schengen_05b_ffc964b`)
- **Stage 1 Freeze Verified**: `INDEPENDENT_REVIEW/stage1_blind/stage1_blind_review.md` SHA-256 = `58611d80e4968757cfd73af04504e5ebfdb009000f184d064a857d6a06cbf734` (exact match to `05B_MANDATE.md`).
- **Environment**: Python `3.11.2`, Z3 `4.15.4` (`z3-solver==4.15.4.0`), `Linux-6.8.0-1062-oracle-aarch64-with-glibc2.36` (see `06_environment.txt`). Zero new packages required.

---

## 1. Baseline Source & Artifact Hashes (`ffc964bba673fd2b225d9630593f0a1aba0a7d4b`)

| File | SHA-256 |
|---|---|
| `MODEL/exploratory/__init__.py` | `5fedb9c910c96e8d7927741a5b869d28890cd03d33d7ef6239c6cf8dfe5eace9` |
| `MODEL/exploratory/core_kernel.py` | `799e7f926fccec057856c96bcbb1887c9f03e31d29762903ab4b5bc7189c7993` |
| `MODEL/exploratory/schengen_oracle.py` | `ed64a9c696d18682c572988cc8f38f81fa24ea554f3c0913f04ac10d3f756881` |
| `MODEL/exploratory/z3_exploratory_probes.py` | `a6f0cac2b8337870544fc9c46a4bfe4dc11c2b838f4fd96ca1f49a6a8afa4ef9` |
| `MODEL/exploratory/run_exploratory.py` | `c92f62ad8cb3d9eede109b9c81c1ebe893214b786d9c1b6e6543b893d05a21f3` |
| `EXPERIMENTS/discovery/exploratory_wave1_manifest.json` | `30df09b57125a530df93a04755f8540deafef70b91095623e54d83925a13479b` |
| `EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md` | `bb701dd05e304cef2839fdbe69277a15375f238727275c56fe92cda77854bd76` |

---

## 2. Direct Execution of `z3_exploratory_probes.py`

Command:
```bash
PYTHONPATH=/tmp/schengen_05b_ffc964b/MODEL/exploratory \
  python3 /tmp/schengen_05b_ffc964b/MODEL/exploratory/z3_exploratory_probes.py
```
Exit code: `0`

Observed stdout:
```text
=== EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING (HYPOTHETICAL_PENDING_REVIEW) ===
[PROBE_1_EES_ART35_6_DAY91_OVERSTAY] primary=SAT witness={'t_enter': 0, 't_apply': 22, 't_permit_effect': 89, 't_permit_decision': 89, 't_permit_service': 89, 't_erase_db_entry': 89, 't_erase_db_visible': 91, 't_eval': 90, 'inclusive_ees_days_at_eval': 91}
[PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL] primary=SAT witness={'t_alert_effect': 1, 't_alert_visible': 1, 't_appeal': 2, 't_suspend_decision': 3, 't_suspend_service': 3, 't_withdraw_db_entry': 3, 't_withdraw_db_visible': 4, 't_approach_ms_c': 3}
[PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT] primary=SAT witness={'t_change_pp': 1, 't_sync': 2, 't_border': 3, 'bio_changed': True, 'new_etias_issued': False, 'mid_verified': False, 'substantive_entitlement': True}
[PROBE_4_LEAN_P5_NON_COMMUTATIVITY] primary=SAT witness={'op_a_code': 0, 'op_a_name': 'Revoke', 'op_b_code': 1, 'op_b_name': 'Synchronize', 'init_res_valid': True, 'init_ees_present': True, 'init_ees_exempt': True, 'init_sync_vis_valid_pending': True, 'init_vis_status': 'REVOKED_EX_NUNC'}
```

---

## 3. Safe Manifest Regeneration & Isolation Defect in `run_exploratory.py`

- **Path-Hardcoding Finding**: `MODEL/exploratory/run_exploratory.py:42-43` hardcodes absolute main-workspace paths:
  - `MANIFEST_PATH = "/home/coder/workspace/shengen/EXPERIMENTS/discovery/exploratory_wave1_manifest.json"`
  - `QUESTIONS_PATH = "/home/coder/workspace/shengen/EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md"`
  Running `python3 run_exploratory.py` directly inside an isolated git worktree would silently overwrite the main workspace's `EXPERIMENTS/` files.
- **Safe Redirected Execution**:
```bash
PYTHONPATH=/tmp/schengen_05b_ffc964b/MODEL/exploratory python3 -c \
  "import run_exploratory as rexp; rexp.MANIFEST_PATH = '/tmp/schengen_05b_ffc964b/repro_manifest.json'; rexp.QUESTIONS_PATH = '/tmp/schengen_05b_ffc964b/repro_questions.md'; raise SystemExit(rexp.main())"
```
Exit code: `0`

Observed stdout:
```text
=== EXPLORATORY_HYPOTHESIS_ONLY — NOT A CONFIRMED LEGAL FINDING (HYPOTHETICAL_PENDING_REVIEW) ===
Manifest written: /tmp/schengen_05b_ffc964b/repro_manifest.json
Questions written: /tmp/schengen_05b_ffc964b/repro_questions.md
Aggregate counts: {'probe_count': 4, 'total_searched_queries': 16, 'total_sat': 8, 'total_unsat': 8, 'total_unknown': 0, 'all_differential_oracle_checks_passed': True}
  - PROBE_1_EES_ART35_6_DAY91_OVERSTAY: Z3=SAT, controls=2/2, oracle_agreed=True, runtime_ms=582.093
  - PROBE_2_SIS_SUSPENSION_SYNC_LAG_REFUSAL: Z3=SAT, controls=2/2, oracle_agreed=True, runtime_ms=20.66
  - PROBE_3_PASSPORT_TRANSLIT_ETIAS_MID_LOCKOUT: Z3=SAT, controls=2/2, oracle_agreed=True, runtime_ms=9.77
  - PROBE_4_LEAN_P5_NON_COMMUTATIVITY: Z3=SAT, controls=2/2, oracle_agreed=True, runtime_ms=22.756
```

- **Diff against Checked-In Artifacts**:
  - `diff -u EXPERIMENTS/counterexamples/exploratory_wave1_questions_for_legal_team.md repro_questions.md`: **0 differences** (byte-for-byte identical).
  - `diff -u EXPERIMENTS/discovery/exploratory_wave1_manifest.json repro_manifest.json`: Differs **only** in `created_at_utc` (`2026-12-03T09:00:19.194515+00:00` vs `2026-12-03T12:38:57.964436+00:00`) and non-deterministic `solver_runtime_ms` / `runtime_ms` timings. All witnesses, counts, control results, cluster signatures, and oracle outcomes reproduced identically.

---

## 4. Epistemic & Approved-Directory Isolation Check

- `MODEL/approved/`, `MODEL/lean/`, and `MODEL/z3/` contain only `.gitkeep`.
- `grep -rl "HYP_"` and `grep -rl "HYPOTHETICAL_PENDING_REVIEW"` across the baseline checkout confirm zero leakage into `MODEL/approved/`, `LEGAL/`, or `GOVERNANCE/CLAIM_LEDGER.csv` (which labels all claims `EXPLORATORY_ONLY`).
