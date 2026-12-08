# Agent independence and access

The matrix in AGENT_ASSIGNMENTS.md defines project authorization. Codex custom agents inherit session permissions. For ordinary specialists, the Director checks write scope at integration. For stronger write confinement, give the worker only a private writable output location and expose inputs as read-only. Keep the live integration checkout under 00's control.

For concurrent writers use separate branches/checkouts pinned to a recorded commit. Assign nonoverlapping paths and reject any out-of-scope diff before accepting the handoff. Keep a file list and source revision for each imported artifact. Run scripts that overwrite manifests only in a disposable checkout or through audited scratch output options. Any access violation goes into the ledger. Retain its evidence, isolate the output and rerun if necessary.

Treat 05A as a separate review with a neutral packet and a fresh, capability-limited endpoint. The main repo is public, so even a read-only checkout or Git worktree with web search can contaminate the review. Establish independence using CLEAN_ROOM_BLIND_REVIEW.md for each new blind assignment. Preserve historical review provenance at its documented assurance level.

Assign 05B independently of the authors, with a pinned target, scope, and frozen blind-review receipt. Keep its checkout disposable. Collect original and resulting target hashes or diffs. Instrumentation belongs in the review harness or in scratch. A requested correction goes to the owner in a separate commit. 00 preserves both positions and their evidence in the dispute register, asks a separate role for corroboration, and refers unresolved dispositive disagreements to the PI.

Use public primary legal material and synthetic or already authorized fixtures. Record statutory provision or decision paragraph, official source, date and applicable version. Identify translations, nonbinding practice, uncertain force and missing versions. Each contested claim gets its supporting and opposing sources. A review record includes baseline, input hashes, environment, commands and result artifacts so a later reviewer can replay the evidence.
