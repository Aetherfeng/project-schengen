"""Validate the frozen archive's trace dispositions before citing v4 results."""
import csv
import json
import re
from collections import Counter
from pathlib import Path

ARCHIVE = Path(__file__).resolve().parent
ROOT = ARCHIVE.parents[1]
ROUND11 = ROOT / (
    "INDEPENDENT_REVIEW/stage2_adversarial/"
    "round11_dynamic_bmc_closure/ROUND11_REPORT.md"
)


def main() -> None:
    report = ROUND11.read_text(encoding="utf-8")
    reviewed = dict(re.findall(r"^\| `(BMC_[^`]+)` \| ([456]) \|", report, flags=re.M))
    corpus = json.loads(
        (ARCHIVE / "dynamic_bmc_traces_k1_to_k6.json").read_text(encoding="utf-8")
    )
    depths = {entry["trace_id"]: entry["depth_k"] for entry in corpus["traces"]}
    with (ARCHIVE / "V4_TRACE_DISPOSITION.csv").open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))

    if len(rows) != 17 or {row["trace_id"]: row["depth"] for row in rows} != reviewed:
        raise SystemExit("Coverage differs from the 17 Round 11 trace rows")
    counts = Counter(row["round11_disposition"] for row in rows)
    if counts != {"PRIORITY_LEGAL_REVIEW": 5, "WEAK_LEGAL_MOTIVATION": 1, "EXCLUDED": 11}:
        raise SystemExit(f"Unexpected disposition counts: {counts}")

    formal_report = (ROOT / "docs/SCHENGEN_PROJECT_MASTER_REPORT_ZH.md").read_text(encoding="utf-8")
    excluded = []
    for row in rows:
        trace_id = row["trace_id"]
        if depths.get(trace_id) != int(row["depth"]) or row["formal_findings_eligible"] != "false":
            raise SystemExit(f"Invalid corpus depth or publication eligibility: {trace_id}")
        if row["round11_disposition"] == "EXCLUDED":
            attacks = set(row["round11_attack"].split("|"))
            report_row = next(line for line in report.splitlines() if line.startswith(f"| `{trace_id}`"))
            if not attacks or not all(attack and attack in report_row for attack in attacks):
                raise SystemExit(f"Round 11 attack reference mismatch: {trace_id}")
            excluded.append(trace_id)

    leaked = [trace_id for trace_id in excluded if trace_id in formal_report]
    if leaked:
        raise SystemExit(f"Excluded trace IDs cited in the master findings: {leaked}")
    print("Frozen corpus: 5 priority + 1 weak + 11 excluded. No excluded IDs in master findings.")


if __name__ == "__main__":
    main()
