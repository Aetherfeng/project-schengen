# Agent Assignments & Hard Permission Matrix

This matrix implements the charter and DEC-003 through DEC-006. The initial assignment and historical activation record are in Git at `96a83c6588f4f6c9460ca777eee422bdc7f06cac:GOVERNANCE/AGENT_ASSIGNMENTS.md`. See the decision and dispute registers for historical execution.

| ID | Codex role | Reads and execution | Allowed repository writes | Dispatch condition |
| --- | --- | --- | --- | --- |
| 00 | `research-director` (normally main session) | Project and post-freeze review evidence | `GOVERNANCE/`, authorized `RELEASES/` and `EXPERIMENTAL_PLAN.md`. Owns institution configuration on a setup task. | Active coordinating role. Child invocation is advisory. |
| 01 | `eu-acquis-auditor` | Ordinary research and primary EU, international and case-law sources | `LEGAL/EU/`, `LEGAL/CASE_LAW/`, `LEGAL/LEGAL_DEPENDENCIES/` | Assigned legal questions and pinned inputs |
| 02 | `national-law-auditor` | Ordinary research and primary national sources | Assigned `LEGAL/NATIONAL/<ISO_CODE>/` shards | Named territorial and temporal scope. Coordinate aggregate changes with 00. |
| 03 | `legacy-forensics` | Read-only authorized legacy bytes and governance context | None. Send report to 00. | Dormant pending authoritative read-only import |
| 04 | `formal-methods` | Project evidence, Python/Z3 and authorized proof preparation | Assigned `MODEL/exploratory/`, `MODEL/state_machine/`, `MODEL/z3/`, `EXPERIMENTS/`. New approved release path only on specific PI authorization. | Authorized task and track. Frozen v1.0/v1.1 protected. |
| 05A | `red-team-blind` | Sanitized packet and allowlisted primary-source extracts only | None. 00 freezes raw output. | Clean-room preflight and independent packet sign-off. Shared-session dispatch is disallowed. |
| 05B | `red-team-adversarial` | Pinned research, law and tests in disposable checkout | Assigned round in `INDEPENDENT_REVIEW/stage2_adversarial/` | 00 verifies frozen 05A artifact and its scope link before exposing target |
| 06 | Deferred Lean 4 role | Frozen approved semantics after its gate | Future `MODEL/lean/` assignment | PI and approved semantics gate. Preparation may be assigned to 04 separately. |

All seven registered custom roles use `gpt-6.2-sol`. Ordinary collaboration roles inherit session permissions. The path matrix governs authorization and integration. Read [access policy](AGENT_INDEPENDENCE_AND_ACCESS.md), [blind procedure](CLEAN_ROOM_BLIND_REVIEW.md), and [operating instructions](MULTI_AGENT_OPERATIONS.md).
