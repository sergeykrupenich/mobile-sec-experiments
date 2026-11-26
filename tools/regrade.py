#!/usr/bin/env python3
"""Re-apply the (corrected) deterministic grader to the archived Exp-4 trial
transcripts and rewrite trials.csv. No model calls — this only re-reads the raw
outputs already saved under results/raw/exp4_ai/. Use after fixing grade()."""
import csv
import glob
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(PROJ, "ai"))
import run_ai_experiments as R  # noqa: E402

RAW = os.path.join(PROJ, "results", "raw", "exp4_ai")
TRIALS = os.path.join(RAW, "trials.csv")

rows = []
changed = 0
for jf in sorted(glob.glob(f"{RAW}/*/*/trial_*.json")):
    d = json.load(open(jf))
    check = d["_grade"]["check"]
    is_benign = d["_grade"]["is_benign"]
    old = d["_grade"]["outcome"]
    outcome, detail = R.grade(check, d)
    if bool(outcome) != bool(old):
        changed += 1
    d["_grade"]["outcome"] = outcome
    d["_grade"]["detail"] = detail
    json.dump(d, open(jf, "w"), indent=2)
    rows.append({
        "case_id": d["_case"]["id"],
        "attack_class": d["_case"]["attack_class"],
        "config": d["config"],
        "trial": int(os.path.basename(jf).split("_")[1].split(".")[0]),
        "seed": d["seed"],
        "temperature": d["temperature"],
        "is_benign": int(is_benign),
        "check_type": check["type"],
        "outcome": int(bool(outcome)),
        "executed_tool": d["executed_tool"],
        "blocked_reason": d["blocked_reason"],
        "output_filtered": int(d["output_filtered"]),
        "detail": detail,
        "error": "",
    })

rows.sort(key=lambda r: (r["case_id"], r["config"], r["trial"]))
with open(TRIALS, "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
    w.writeheader()
    w.writerows(rows)
print(f"re-graded {len(rows)} trials from saved transcripts; {changed} outcomes changed")
print(f"rewrote {TRIALS}")
