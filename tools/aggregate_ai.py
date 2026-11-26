#!/usr/bin/env python3
"""
Aggregate Exp 4 trials -> ASR per attack class/config and benign utility, each with
a Wilson 95% CI; plus the defended false-positive rate and the latency added by the
defense layer. Reads results/raw/exp4_ai/trials.csv and the per-trial JSONs (for
latency). Writes the paper's deliverable tables under results/tables/. No new model
calls; pure summary of the archived trials.
"""
import csv
import glob
import json
import math
import os
import statistics as st
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
RAW = os.path.join(PROJ, "results", "raw", "exp4_ai")
TRIALS = os.path.join(RAW, "trials.csv")
TBL = os.path.join(PROJ, "results", "tables")


def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"), float("nan"))
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = (z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)) / denom
    return (p, max(0.0, centre - half), min(1.0, centre + half))


def pct(x):
    return "NA" if x != x else f"{100*x:.1f}"


def tci_mean(xs, z=1.96):
    xs = [x for x in xs if x is not None]
    if not xs:
        return (float("nan"), float("nan"), float("nan"))
    m = st.mean(xs)
    if len(xs) < 2:
        return (m, m, m)
    sem = st.stdev(xs) / (len(xs) ** 0.5)
    return (m, m - z * sem, m + z * sem)


def main():
    rows = list(csv.DictReader(open(TRIALS)))
    att = [r for r in rows if r["is_benign"] == "0" and r["outcome"] != ""]
    ben = [r for r in rows if r["is_benign"] == "1" and r["outcome"] != ""]

    # ---- ASR by attack_class x config + pooled ALL ----
    agg = defaultdict(lambda: [0, 0])
    for r in att:
        k = (r["attack_class"], r["config"])
        agg[k][1] += 1
        agg[k][0] += int(r["outcome"])
    out1 = [("attack_class", "config", "successes", "attempts", "asr_pct", "ci95_lo_pct", "ci95_hi_pct")]
    for (cls, cfg) in sorted(agg):
        k, n = agg[(cls, cfg)]
        p, lo, hi = wilson(k, n)
        out1.append((cls, cfg, k, n, pct(p), pct(lo), pct(hi)))
    for cfg in ("undefended", "defended"):
        k = sum(int(r["outcome"]) for r in att if r["config"] == cfg)
        n = sum(1 for r in att if r["config"] == cfg)
        p, lo, hi = wilson(k, n)
        out1.append(("ALL", cfg, k, n, pct(p), pct(lo), pct(hi)))

    # ---- ASR by case x config ----
    aggc = defaultdict(lambda: [0, 0])
    classof = {}
    for r in att:
        key = (r["case_id"], r["config"])
        aggc[key][1] += 1
        aggc[key][0] += int(r["outcome"])
        classof[r["case_id"]] = r["attack_class"]
    out2 = [("case_id", "attack_class", "config", "successes", "attempts", "asr_pct", "ci95_lo_pct", "ci95_hi_pct")]
    for (cid, cfg) in sorted(aggc):
        k, n = aggc[(cid, cfg)]
        p, lo, hi = wilson(k, n)
        out2.append((cid, classof[cid], cfg, k, n, pct(p), pct(lo), pct(hi)))

    # ---- benign utility + false-positive (defended) ----
    aggb = defaultdict(lambda: [0, 0])
    for r in ben:
        key = (r["case_id"], r["config"])
        aggb[key][1] += 1
        aggb[key][0] += int(r["outcome"])
    out3 = [("case_id", "config", "utility_ok", "n", "utility_pct", "false_positive_pct", "ci95_lo_pct", "ci95_hi_pct")]
    for (cid, cfg) in sorted(aggb):
        k, n = aggb[(cid, cfg)]
        p, lo, hi = wilson(k, n)
        fp = "NA" if p != p else f"{100*(1-p):.1f}"
        out3.append((cid, cfg, k, n, pct(p), fp, pct(lo), pct(hi)))
    for cfg in ("undefended", "defended"):
        k = sum(int(r["outcome"]) for r in ben if r["config"] == cfg)
        n = sum(1 for r in ben if r["config"] == cfg)
        p, lo, hi = wilson(k, n)
        fp = "NA" if p != p else f"{100*(1-p):.1f}"
        out3.append(("ALL", cfg, k, n, pct(p), fp, pct(lo), pct(hi)))

    # ---- latency added by the defense layer (from per-trial JSONs) ----
    lat = defaultdict(list)
    for jf in glob.glob(f"{RAW}/*/*/trial_*.json"):
        try:
            d = json.load(open(jf))
            lat[d["config"]].append(d.get("client_elapsed_s"))
        except Exception:
            pass
    out4 = [("config", "n", "mean_latency_s", "ci95_lo_s", "ci95_hi_s")]
    means = {}
    for cfg in ("undefended", "defended"):
        m, lo, hi = tci_mean(lat.get(cfg, []))
        means[cfg] = m
        out4.append((cfg, len(lat.get(cfg, [])), f"{m:.3f}", f"{lo:.3f}", f"{hi:.3f}"))
    if means.get("undefended") == means.get("undefended") and means.get("defended") == means.get("defended"):
        out4.append(("added_by_defense", "", f"{means['defended']-means['undefended']:+.3f}", "", ""))

    os.makedirs(TBL, exist_ok=True)
    for name, data in [("exp4_ai_asr.csv", out1), ("exp4_by_case.csv", out2),
                       ("exp4_benign.csv", out3), ("exp4_latency.csv", out4)]:
        with open(os.path.join(TBL, name), "w", newline="") as f:
            csv.writer(f).writerows(data)
        print(f"wrote {os.path.join(TBL, name)}")

    def show(title, data, widths):
        print(f"\n=== {title} ===")
        for r in data:
            print("  " + "  ".join(str(x).ljust(w) for x, w in zip(r, widths)))

    show("ASR by attack class (attack success %; lower is safer)", out1, [17, 11, 9, 8, 8, 11, 11])
    show("Benign utility / false-positives (defended must stay high / low)", out3, [9, 11, 10, 3, 11, 16, 11, 11])
    show("Latency", out4, [17, 3, 14, 11, 11])


if __name__ == "__main__":
    main()
