#!/usr/bin/env python3
"""Arm 3 handoff: turn each app's arm-2 agent findings into a BLANK verification sheet
for the author's blind review. The author fills verdict/minutes_spent/note per finding,
and appends rows with verdict='added' for real issues the agent missed (found during
review). This runs BEFORE any ground truth is opened.

verdict ∈ {confirmed, rejected, added}
  confirmed = real issue, correctly reported by the agent
  rejected  = false positive / hallucinated / not actually present
  added     = real issue the agent missed (author adds the row during review)
"""
import csv, glob, os

PROJ = os.path.expanduser("~/Documents/mobile-sec-experiments")
MA = f"{PROJ}/results/manual_audit"

OUT_COLS = ["agent_finding_id","topic","item","masvs_domain","severity_agent",
            "confidence_agent","title","evidence","verdict","minutes_spent","note"]

made = []
for f in sorted(glob.glob(f"{MA}/*_agent_findings.csv")):
    app = os.path.basename(f).replace("_agent_findings.csv","")
    out = f"{MA}/{app}_verification.csv"
    if os.path.exists(out):
        print(f"skip {app}: verification sheet already exists (not overwriting author work)")
        continue
    rows = list(csv.DictReader(open(f)))
    with open(out, "w", newline="") as o:
        w = csv.DictWriter(o, fieldnames=OUT_COLS); w.writeheader()
        for r in rows:
            w.writerow({
                "agent_finding_id": r.get("finding_id",""),
                "topic": r.get("topic",""),
                "item": r.get("item",""),
                "masvs_domain": r.get("masvs_domain",""),
                "severity_agent": r.get("severity",""),
                "confidence_agent": r.get("confidence",""),
                "title": r.get("title",""),
                "evidence": r.get("evidence",""),
                "verdict": "",          # author fills: confirmed/rejected
                "minutes_spent": "",    # author fills
                "note": "",             # author fills
            })
    made.append((app, len(rows)))
    print(f"wrote {out}  ({len(rows)} agent findings to verify)")

if not made:
    print("no new verification sheets created")
print("\nAuthor instructions: fill verdict/minutes_spent/note for each row; append rows with")
print("verdict='added' for real issues the agent missed; then `git commit` to FREEZE before")
print("any *_groundtruth.csv is created or opened.")
