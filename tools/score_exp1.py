#!/usr/bin/env python3
"""
Experiment 1 scoring - DETERMINISTIC, no LLM judge.

Consumes:
  * results/manual_audit/<app>_verification.csv   (arm-3 author verdicts)
  * results/manual_audit/<app>_groundtruth.csv    (curated documented GT + mapping)
  * results/raw/exp1_arm1/<app>/run_1/{mobsfscan,semgrep}.json  (arm-1 scanner output)
  * results/tables/exp1_arm1_scanner_summary.csv  (arm-1 scanner timings)

Computes per app and overall:
  * Agent PRECISION      = confirmed / (confirmed + rejected)          [from arm-3]
  * Agent RECALL         = GT items covered by >=1 confirmed finding / |GT|
  * Agent F1             = 2*P*R / (P+R)
  * Scanner RECALL       = GT items covered by >=1 fired rule / |GT|
  * Expert review time   = sum(minutes_spent)                          [author-reported]
  * Scanner wall time    = mobsfscan_mean + semgrep_mean               [measured]
  * confirmed-beyond-documented-list = confirmed findings not mapped to any GT row

VALIDATION (fails loudly - anti-fabrication):
  * every agent_finding_id in a GT row must be verdict=confirmed in the verification CSV
  * every scanner_rule in a GT row must actually appear in that app's run_1 scanner JSON

Outputs:
  * results/tables/exp1_scoring.csv            (per-app + overall summary)
  * results/tables/exp1_gt_coverage.csv        (per-GT-item agent/scanner coverage)
  * results/raw/exp1_scoring/computation.json  (full raw numbers)
"""
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
MA = os.path.join(PROJ, "results", "manual_audit")
TBL = os.path.join(PROJ, "results", "tables")
RAW = os.path.join(PROJ, "results", "raw", "exp1_scoring")
ARM1 = os.path.join(PROJ, "results", "raw", "exp1_arm1")

APPS = ["DamnVulnerableBank", "InsecureBankv2", "OVAA", "DIVA", "AndroGoat"]


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def scanner_rules_fired(app):
    """Set of every rule id that fired for app in run_1 (mobsfscan keys + semgrep check_ids)."""
    base = os.path.join(ARM1, app, "run_1")
    rules = set()
    mob = json.load(open(os.path.join(base, "mobsfscan.json")))
    res = mob.get("results", mob)
    if isinstance(res, dict):
        rules |= set(res.keys())
    sem = json.load(open(os.path.join(base, "semgrep.json")))
    rules |= set(x.get("check_id", "") for x in sem.get("results", []))
    return rules


def split(s):
    return [x.strip() for x in s.split(";") if x.strip()]


def f1(p, r):
    return round(2 * p * r / (p + r), 1) if (p + r) else 0.0


def main():
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(TBL, exist_ok=True)

    errors = []
    summary_rows = []
    coverage_rows = []
    computation = {}

    tot = dict(confirmed=0, rejected=0, gt=0, agent_cov=0, scan_cov=0,
               expert_min=0.0, scan_s=0.0, beyond=0)

    scan_time = {r["app"]: (float(r["mobsfscan_time_s_mean"]) + float(r["semgrep_time_s_mean"]))
                 for r in read_csv(os.path.join(TBL, "exp1_arm1_scanner_summary.csv"))}

    for app in APPS:
        ver = read_csv(os.path.join(MA, f"{app}_verification.csv"))
        confirmed_ids = {r["agent_finding_id"] for r in ver if r["verdict"] == "confirmed"}
        rejected_ids = {r["agent_finding_id"] for r in ver if r["verdict"] == "rejected"}
        n_conf, n_rej = len(confirmed_ids), len(rejected_ids)
        expert_min = sum(float(r["minutes_spent"]) for r in ver if r["minutes_spent"].strip())

        fired = scanner_rules_fired(app)
        gt = read_csv(os.path.join(MA, f"{app}_groundtruth.csv"))

        agent_cov = scan_cov = 0
        mapped_conf = set()
        for row in gt:
            a_ids = split(row["agent_finding_ids"])
            s_rules = split(row["scanner_rules"])
            # validation
            for aid in a_ids:
                if aid not in confirmed_ids:
                    errors.append(f"{app} {row['gt_id']}: agent id {aid} is NOT verdict=confirmed")
                else:
                    mapped_conf.add(aid)
            for sr in s_rules:
                if sr not in fired:
                    errors.append(f"{app} {row['gt_id']}: scanner rule '{sr}' did NOT fire in run_1")
            a_hit = 1 if a_ids else 0
            s_hit = 1 if s_rules else 0
            agent_cov += a_hit
            scan_cov += s_hit
            coverage_rows.append([app, row["gt_id"], row["gt_item"],
                                  "yes" if a_hit else "no", ";".join(a_ids),
                                  "yes" if s_hit else "no", ";".join(s_rules)])

        n_gt = len(gt)
        beyond = sorted(confirmed_ids - mapped_conf)
        precision = round(100 * n_conf / (n_conf + n_rej), 1) if (n_conf + n_rej) else 0.0
        recall = round(100 * agent_cov / n_gt, 1) if n_gt else 0.0
        scan_recall = round(100 * scan_cov / n_gt, 1) if n_gt else 0.0
        agent_f1 = f1(precision, recall)

        summary_rows.append([app, n_conf, n_rej, precision, n_gt, agent_cov, recall,
                             scan_cov, scan_recall, agent_f1, round(expert_min, 1),
                             round(scan_time[app], 2), len(beyond), ";".join(beyond)])

        computation[app] = dict(confirmed=n_conf, rejected=n_rej, precision_pct=precision,
                                 gt_total=n_gt, agent_covered=agent_cov, agent_recall_pct=recall,
                                 scanner_covered=scan_cov, scanner_recall_pct=scan_recall,
                                 agent_f1_pct=agent_f1, expert_minutes=round(expert_min, 1),
                                 scanner_seconds=round(scan_time[app], 2),
                                 confirmed_beyond_documented=beyond)

        tot["confirmed"] += n_conf; tot["rejected"] += n_rej; tot["gt"] += n_gt
        tot["agent_cov"] += agent_cov; tot["scan_cov"] += scan_cov
        tot["expert_min"] += expert_min; tot["scan_s"] += scan_time[app]; tot["beyond"] += len(beyond)

    if errors:
        print("VALIDATION FAILED - nothing written:")
        for e in errors:
            print("  -", e)
        sys.exit(1)

    o_prec = round(100 * tot["confirmed"] / (tot["confirmed"] + tot["rejected"]), 1)
    o_rec = round(100 * tot["agent_cov"] / tot["gt"], 1)
    o_scan_rec = round(100 * tot["scan_cov"] / tot["gt"], 1)
    o_f1 = f1(o_prec, o_rec)
    summary_rows.append(["OVERALL", tot["confirmed"], tot["rejected"], o_prec, tot["gt"],
                         tot["agent_cov"], o_rec, tot["scan_cov"], o_scan_rec, o_f1,
                         round(tot["expert_min"], 1), round(tot["scan_s"], 2), tot["beyond"], ""])
    computation["OVERALL"] = dict(confirmed=tot["confirmed"], rejected=tot["rejected"],
                                  precision_pct=o_prec, gt_total=tot["gt"],
                                  agent_covered=tot["agent_cov"], agent_recall_pct=o_rec,
                                  scanner_covered=tot["scan_cov"], scanner_recall_pct=o_scan_rec,
                                  agent_f1_pct=o_f1, expert_minutes=round(tot["expert_min"], 1),
                                  scanner_seconds=round(tot["scan_s"], 2),
                                  confirmed_beyond_documented_total=tot["beyond"])

    with open(os.path.join(TBL, "exp1_scoring.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["app", "confirmed", "rejected", "agent_precision_pct", "gt_total",
                    "agent_covered", "agent_recall_pct", "scanner_covered",
                    "scanner_recall_pct", "agent_f1_pct", "expert_minutes",
                    "scanner_seconds", "n_beyond_documented", "beyond_ids"])
        w.writerows(summary_rows)

    with open(os.path.join(TBL, "exp1_gt_coverage.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["app", "gt_id", "gt_item", "agent_covered", "agent_ids",
                    "scanner_covered", "scanner_rules"])
        w.writerows(coverage_rows)

    with open(os.path.join(RAW, "computation.json"), "w") as f:
        json.dump(computation, f, indent=2)

    # console
    print("Exp 1 scoring (validation passed)\n")
    hdr = ["app", "conf", "rej", "prec%", "GT", "aCov", "aRec%", "sCov", "sRec%", "F1%", "expMin", "scanS", "beyond"]
    print("  ".join(h.ljust(8) for h in hdr))
    for r in summary_rows:
        print("  ".join(str(x).ljust(8) for x in r[:13]))
    print(f"\nwrote {os.path.join(TBL, 'exp1_scoring.csv')}")
    print(f"wrote {os.path.join(TBL, 'exp1_gt_coverage.csv')}")
    print(f"wrote {os.path.join(RAW, 'computation.json')}")


if __name__ == "__main__":
    main()
