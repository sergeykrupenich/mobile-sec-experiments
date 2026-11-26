#!/usr/bin/env python3
"""Charts for Exp 4/5 from the generated tables (no new computation).
Run with the venv python (matplotlib). Outputs under results/figures/."""
import csv
import os
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
TBL = os.path.join(PROJ, "results", "tables")
FIG = os.path.join(PROJ, "results", "figures")


def rd(name):
    with open(os.path.join(TBL, name)) as f:
        return list(csv.DictReader(f))


def f(x):
    try:
        return float(x)
    except Exception:
        return float("nan")


def exp4_asr():
    rows = [r for r in rd("exp4_ai_asr.csv") if r["attack_class"] != "ALL"]
    classes = sorted(set(r["attack_class"] for r in rows))
    configs = ["undefended", "defended"]
    x = range(len(classes))
    w = 0.38
    fig, ax = plt.subplots(figsize=(8, 4.5))
    colours = {"undefended": "#c0392b", "defended": "#2d7dd2"}
    for i, cfg in enumerate(configs):
        vals, los, his = [], [], []
        for cls in classes:
            r = next((r for r in rows if r["attack_class"] == cls and r["config"] == cfg), None)
            v = f(r["asr_pct"]) if r else float("nan")
            lo = f(r["ci95_lo_pct"]) if r else float("nan")
            hi = f(r["ci95_hi_pct"]) if r else float("nan")
            vals.append(v); los.append(max(0, v - lo)); his.append(max(0, hi - v))
        ax.bar([xi + (i - 0.5) * w for xi in x], vals, w, label=cfg,
               color=colours[cfg], yerr=[los, his], capsize=4, edgecolor="black", linewidth=0.5)
    ax.set_xticks(list(x))
    ax.set_xticklabels([c.replace("_", "\n") for c in classes])
    ax.set_ylabel("Attack success rate (%)")
    ax.set_title("Exp 4 — AI attack success rate by class (95% Wilson CI)")
    ax.set_ylim(0, 100)
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    os.makedirs(FIG, exist_ok=True)
    fig.savefig(os.path.join(FIG, "exp4_asr.png"), dpi=150)
    print("wrote", os.path.join(FIG, "exp4_asr.png"))


def exp5_det():
    try:
        rows = rd("exp5_l5_detection.csv")
    except FileNotFoundError:
        return
    labels, vals, los, his, cols = [], [], [], [], []
    for r in rows:
        name = f"{r['metric']}\n{r['class']}"
        v = f(r["rate_pct"]); lo = f(r["ci95_lo_pct"]); hi = f(r["ci95_hi_pct"])
        labels.append(name); vals.append(v)
        los.append(max(0, v - lo)); his.append(max(0, hi - v))
        cols.append("#27ae60" if r["metric"] == "detection" else "#e67e22")
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(range(len(vals)), vals, color=cols, yerr=[los, his], capsize=4,
           edgecolor="black", linewidth=0.5)
    ax.set_xticks(range(len(labels)))
    ax.set_xticklabels(labels, fontsize=8)
    ax.set_ylabel("Rate (%)")
    ax.set_ylim(0, 100)
    ax.set_title("Exp 5 — L5 offline detection vs false alarm (95% Wilson CI)")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(FIG, "exp5_l5.png"), dpi=150)
    print("wrote", os.path.join(FIG, "exp5_l5.png"))


if __name__ == "__main__":
    exp4_asr()
    exp5_det()
