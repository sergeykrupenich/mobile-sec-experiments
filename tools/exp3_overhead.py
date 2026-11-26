#!/usr/bin/env python3
"""
Experiment 3 — RASP overhead (cost of the defenses). Measures three flavors
(baseline / l1l3 / l1l5) on the emulator:

  * startup latency: am start -W of MainActivity, N>=20, median + IQR. WaitTime is the
    comparable metric across flavors (it includes onCreate, where the RASP checks run);
    TotalTime only exists for baseline because l1l3/l1l5 self-terminate on the rooted
    emulator before a first frame is drawn.
  * memory (PSS) and CPU: measured with the SAME frida L1-L3 bypass attached to ALL
    three flavors, so every flavor carries the identical frida overhead and the
    inter-flavor DELTA reflects only the RASP layers (this also lets l1l3/l1l5 reach a
    live state instead of self-terminating). N>=5.
  * apk size per flavor (deterministic).

Nothing is fabricated: raw per-run values are saved under results/raw/exp3_overhead/.
"""
import csv
import os
import re
import statistics as st
import subprocess
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
RAW = os.path.join(PROJ, "results", "raw", "exp3_overhead")
TBL = os.path.join(PROJ, "results", "tables")
APKDIR = os.path.join(PROJ, "apps", "Damn-Vulnerable-Bank", "DamnVulnerableBank",
                      "app", "build", "outputs", "apk")
BYPASS = os.path.join(HERE, "frida", "bypass_l1l3.js")
PKG = "com.app.damnvulnerablebank"
SERIAL = "emulator-5554"
FLAVORS = {
    "baseline": f"{APKDIR}/baseline/debug/app-baseline-debug.apk",
    "l1l3": f"{APKDIR}/l1l3/debug/app-l1l3-debug.apk",
    "l1l5": f"{APKDIR}/l1l5/debug/app-l1l5-debug.apk",
}
N_START = int(os.environ.get("EXP3_N_START", "20"))
N_MEM = int(os.environ.get("EXP3_N_MEM", "6"))


def adb(*a, timeout=45):
    try:
        return subprocess.run(["adb", "-s", SERIAL] + list(a), capture_output=True,
                              text=True, timeout=timeout).stdout
    except subprocess.TimeoutExpired:
        subprocess.run(["adb", "-s", SERIAL, "shell", "am", "force-stop", PKG],
                       capture_output=True, text=True, timeout=20)
        return ""


def install(apk):
    adb("uninstall", PKG)
    adb("install", "-r", "-g", apk)


def iqr(xs):
    xs = sorted(xs)
    if len(xs) < 4:
        return (min(xs), max(xs)) if xs else (float("nan"), float("nan"))
    q1 = st.median(xs[:len(xs) // 2])
    q3 = st.median(xs[(len(xs) + 1) // 2:])
    return (q1, q3)


def startup_latency(flavor):
    install(FLAVORS[flavor])
    waits, totals = [], []
    for i in range(N_START):
        adb("shell", "am", "force-stop", PKG)
        time.sleep(0.5)
        out = adb("shell", "am", "start", "-W", "-n", f"{PKG}/.MainActivity", timeout=30)
        w = re.search(r"WaitTime:\s*(\d+)", out)
        t = re.search(r"TotalTime:\s*(\d+)", out)
        if w:
            waits.append(int(w.group(1)))
        if t:
            totals.append(int(t.group(1)))
    return waits, totals


def mem_cpu_under_bypass(flavor):
    """Spawn flavor under the L1-L3 bypass (so l1l3/l1l5 stay alive), sample PSS + CPU."""
    install(FLAVORS[flavor])
    pss_samples, cpu_samples = [], []
    for i in range(N_MEM):
        dev = frida.get_device(SERIAL, timeout=10)
        pid = dev.spawn([PKG])
        session = dev.attach(pid)
        s = session.create_script(open(BYPASS).read())
        s.load()
        dev.resume(pid)
        time.sleep(4)
        apppid = adb("shell", "pidof", PKG).strip()
        if apppid:
            mem = adb("shell", "dumpsys", "meminfo", apppid.split()[0])
            m = re.search(r"TOTAL PSS:\s+(\d+)", mem)
            if m:
                pss_samples.append(int(m.group(1)))
            cpu = adb("shell", "dumpsys", "cpuinfo")
            c = re.search(r"([\d.]+)%\s+" + re.escape(apppid.split()[0]) + r"/", cpu)
            if c:
                cpu_samples.append(float(c.group(1)))
        try:
            session.detach()
        except Exception:
            pass
        adb("shell", "am", "force-stop", PKG)
        time.sleep(0.5)
    return pss_samples, cpu_samples


def main():
    os.makedirs(RAW, exist_ok=True)
    os.makedirs(TBL, exist_ok=True)
    rows = [("metric", "variant", "value", "unit", "N", "spread_lo", "spread_hi", "spread_kind")]
    raw = {}

    for flavor in FLAVORS:
        waits, totals = startup_latency(flavor)
        raw[f"{flavor}_wait"] = waits
        raw[f"{flavor}_total"] = totals
        if waits:
            lo, hi = iqr(waits)
            rows.append(("startup_waittime", flavor, round(st.median(waits), 1), "ms",
                         len(waits), round(lo, 1), round(hi, 1), "IQR"))
        if totals:
            lo, hi = iqr(totals)
            rows.append(("startup_totaltime", flavor, round(st.median(totals), 1), "ms",
                         len(totals), round(lo, 1), round(hi, 1), "IQR"))
        size = os.path.getsize(FLAVORS[flavor])
        rows.append(("apk_size", flavor, round(size / 1024, 1), "KiB", 1, "", "", ""))

    for flavor in FLAVORS:
        pss, cpu = mem_cpu_under_bypass(flavor)
        raw[f"{flavor}_pss"] = pss
        raw[f"{flavor}_cpu"] = cpu
        if pss:
            lo, hi = iqr(pss)
            rows.append(("memory_pss_bypass", flavor, round(st.median(pss) / 1024, 1), "MiB",
                         len(pss), round(lo / 1024, 1), round(hi / 1024, 1), "IQR"))
        if cpu:
            rows.append(("cpu_pct_bypass", flavor, round(st.median(cpu), 2), "%",
                         len(cpu), round(min(cpu), 2), round(max(cpu), 2), "range"))

    import json
    with open(os.path.join(RAW, "raw_samples.json"), "w") as f:
        json.dump(raw, f, indent=2)
    out = os.path.join(TBL, "exp3_rasp_overhead.csv")
    with open(out, "w", newline="") as f:
        csv.writer(f).writerows(rows)
    print(f"wrote {out}")
    for r in rows:
        print("  " + "  ".join(str(x).ljust(w) for x, w in
              zip(r, [19, 9, 8, 5, 3, 9, 9, 7])))


if __name__ == "__main__":
    main()
