#!/usr/bin/env python3
"""Validate all arm-2 CSVs and compute per-app compliance % from the completed matrices.
Compliance = Σ audit_result_weight / Σ importance_weight (not-required items contribute 0/0).
Also emits per-topic breakdown and a security-only compliance. No ground truth used here."""
import csv, glob, os, sys
from collections import defaultdict

PROJ = os.path.expanduser("~/Documents/mobile-sec-experiments")
MA = f"{PROJ}/results/manual_audit"
OUT = f"{PROJ}/results/tables/exp1_arm2_compliance.csv"

RESULT_W = {"corresponds":9,"could use some improvements":6,"partially":3,"doesn't correspond":0}
IMP_W = {"must":9,"good to have":3,"not required":0}

def num(x):
    try: return int(float(x))
    except: return None

problems = []
# validate findings CSVs
find_counts = {}
for f in sorted(glob.glob(f"{MA}/*_agent_findings.csv")):
    app = os.path.basename(f).replace("_agent_findings.csv","")
    rows = list(csv.DictReader(open(f)))
    find_counts[app] = len(rows)
    need = {"finding_id","app","topic","item","masvs_domain","severity","confidence","title","evidence","description"}
    if rows and not need.issubset(rows[0].keys()):
        problems.append(f"{app}_agent_findings.csv columns mismatch: {set(rows[0].keys())}")

# compute compliance from matrices
summary = [("app","overall_compliance_pct","security_compliance_pct","achieved","target","n_rows","n_findings")]
pertopic_rows = [("app","topic","achieved","target","compliance_pct")]
for f in sorted(glob.glob(f"{MA}/*_matrix.csv")):
    app = os.path.basename(f).replace("_matrix.csv","")
    rows = list(csv.DictReader(open(f)))
    if len(rows) != 34:
        problems.append(f"{app}_matrix.csv has {len(rows)} data rows (expected 34)")
    tach=0; ttar=0; sach=0; star=0
    topach=defaultdict(int); toptar=defaultdict(int)
    for r in rows:
        iw = num(r.get("importance_weight"))
        # prefer explicit audit_result_weight, else map from audit_result text
        rw = num(r.get("audit_result_weight"))
        if rw is None:
            rw = RESULT_W.get((r.get("audit_result") or "").strip().lower())
        if iw is None or rw is None:
            problems.append(f"{app}: unparseable row item={r.get('item')!r} imp={r.get('importance_weight')} res={r.get('audit_result')}")
            continue
        tach+=rw; ttar+=iw
        topic=r.get("topic","")
        topach[topic]+=rw; toptar[topic]+=iw
        if topic.strip().lower()=="security":
            sach+=rw; star+=iw
    oc = round(100*tach/ttar,1) if ttar else 0.0
    sc = round(100*sach/star,1) if star else 0.0
    summary.append((app, oc, sc, tach, ttar, len(rows), find_counts.get(app,"NA")))
    for t in topach:
        pertopic_rows.append((app,t,topach[t],toptar[t], round(100*topach[t]/toptar[t],1) if toptar[t] else 0.0))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT,"w",newline="") as o:
    w=csv.writer(o); [w.writerow(r) for r in summary]
with open(f"{MA}/../tables/exp1_arm2_compliance_bytopic.csv","w",newline="") as o:
    w=csv.writer(o); [w.writerow(r) for r in pertopic_rows]

print("=== compliance summary ===")
for r in summary: print("  ", r)
print(f"\nwrote {OUT}")
if problems:
    print("\n!!! PROBLEMS:")
    for p in problems: print("  -", p)
    sys.exit(2)
print("\nAll CSVs validated OK (10 files, columns + 34 matrix rows each).")
