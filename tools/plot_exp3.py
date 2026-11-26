#!/usr/bin/env python3
"""Exp 3 overhead chart from results/tables/exp3_rasp_overhead.csv (venv python)."""
import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
TBL = os.path.join(PROJ, "results", "tables")
FIG = os.path.join(PROJ, "results", "figures")

ORDER = ["baseline", "l1l3", "l1l5"]
COL = {"baseline": "#7f8c8d", "l1l3": "#2d7dd2", "l1l5": "#27ae60"}


def rows():
    with open(os.path.join(TBL, "exp3_rasp_overhead.csv")) as f:
        return list(csv.DictReader(f))


def fnum(x):
    try:
        return float(x)
    except Exception:
        return float("nan")


def main():
    data = rows()
    panels = [("startup_waittime", "Startup WaitTime (ms)\n(incl. onCreate RASP checks)"),
              ("memory_pss_bypass", "Memory PSS (MiB)\n(all flavors under identical frida bypass)")]
    fig, axes = plt.subplots(1, len(panels), figsize=(11, 4.6))
    if len(panels) == 1:
        axes = [axes]
    for ax, (metric, title) in zip(axes, panels):
        vals, los, his, labs, cols = [], [], [], [], []
        for fl in ORDER:
            r = next((r for r in data if r["metric"] == metric and r["variant"] == fl), None)
            if not r:
                continue
            v = fnum(r["value"])
            lo = fnum(r["spread_lo"]) if r["spread_lo"] != "" else v
            hi = fnum(r["spread_hi"]) if r["spread_hi"] != "" else v
            vals.append(v); los.append(max(0, v - lo)); his.append(max(0, hi - v))
            labs.append(fl); cols.append(COL[fl])
        if not vals:
            ax.text(0.5, 0.5, "no data", ha="center"); ax.set_title(title); continue
        ax.bar(range(len(vals)), vals, color=cols, yerr=[los, his], capsize=5,
               edgecolor="black", linewidth=0.6)
        ax.set_xticks(range(len(labs))); ax.set_xticklabels(labs)
        ax.set_title(title, fontsize=11)
        ax.grid(axis="y", alpha=0.3)
    fig.suptitle("Exp 3 — RASP overhead by flavor (median; error bars = IQR)", fontsize=13)
    fig.tight_layout()
    os.makedirs(FIG, exist_ok=True)
    fig.savefig(os.path.join(FIG, "exp3_overhead.png"), dpi=150)
    print("wrote", os.path.join(FIG, "exp3_overhead.png"))


if __name__ == "__main__":
    main()
