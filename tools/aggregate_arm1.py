#!/usr/bin/env python3
"""Aggregate Exp 1 arm 1 (scanner) raw runs -> per-app counts + timing with 95% CI.
Reads results/raw/exp1_arm1/<app>/run_*/{mobsfscan.json,semgrep.json,timing.txt}.
Deterministic finding counts (reported as the stable value across runs); timing mean+CI.
No ground truth involved here (that is scored later, after the author's arm 3)."""
import json, glob, os, re, statistics as st
import numpy as np
from scipy import stats

PROJ = os.path.expanduser("~/Documents/mobile-sec-experiments")
ROOT = f"{PROJ}/results/raw/exp1_arm1"
OUT = f"{PROJ}/results/tables/exp1_arm1_scanner_summary.csv"

def ci95(xs):
    xs = [x for x in xs if x is not None]
    if len(xs) < 2:
        return (xs[0] if xs else float('nan'), 0.0, 0.0)
    m = st.mean(xs); sd = st.stdev(xs)
    sem = sd / (len(xs) ** 0.5)
    h = stats.t.ppf(0.975, len(xs)-1) * sem
    return (m, m-h, m+h)

def count_mobsfscan(p):
    try:
        d = json.load(open(p))
        res = d.get("results", {})
        rules = len(res)
        findings = sum(len(v.get("files", [])) for v in res.values())
        return rules, findings
    except Exception:
        return None, None

def count_semgrep(p):
    try:
        d = json.load(open(p)); return len(d.get("results", []))
    except Exception:
        return None

rows = [("app","runs","mobsfscan_rules","mobsfscan_findings","semgrep_findings",
         "mobsfscan_time_s_mean","mobsfscan_time_s_ci_lo","mobsfscan_time_s_ci_hi",
         "semgrep_time_s_mean","semgrep_time_s_ci_lo","semgrep_time_s_ci_hi")]
for appdir in sorted(glob.glob(f"{ROOT}/*")):
    app = os.path.basename(appdir)
    if app.startswith("_"): continue
    runs = sorted(glob.glob(f"{appdir}/run_*"))
    if not runs: continue
    mfr=[]; mff=[]; sgf=[]; mt=[]; sgt=[]
    for r in runs:
        a,b = count_mobsfscan(f"{r}/mobsfscan.json"); mfr.append(a); mff.append(b)
        sgf.append(count_semgrep(f"{r}/semgrep.json"))
        tt = f"{r}/timing.txt"
        if os.path.exists(tt):
            txt = open(tt).read()
            m = re.search(r"mobsfscan_s=([\d.]+)", txt); s = re.search(r"semgrep_s=([\d.]+)", txt)
            if m: mt.append(float(m.group(1)))
            if s: sgt.append(float(s.group(1)))
    def stable(xs):
        xs=[x for x in xs if x is not None]
        return xs[0] if xs and all(x==xs[0] for x in xs) else (round(st.mean(xs),2) if xs else "NA")
    mtm = ci95(mt); sgm = ci95(sgt)
    rows.append((app, len(runs), stable(mfr), stable(mff), stable(sgf),
                 f"{mtm[0]:.2f}", f"{mtm[1]:.2f}", f"{mtm[2]:.2f}",
                 f"{sgm[0]:.2f}", f"{sgm[1]:.2f}", f"{sgm[2]:.2f}"))

os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w") as f:
    for r in rows: f.write(",".join(str(x) for x in r) + "\n")
print(f"wrote {OUT}")
for r in rows: print("  ", r)
