#!/usr/bin/env python3
"""
Experiment 3 — RASP effectiveness: do the proposed L4/L5 layers stop attacks that
pass L1-L3?  Runs four attacks on the l1l3 and l1l5 flavors on the rooted emulator.

Method notes (honest):
  * The device is a rooted emulator, so L1-L3 (root/frida detection) fires first and
    calls finish(). To test whether L4 catches what gets *past* L1-L3, the attacker
    first neutralises L1-L3 with frida (tools/frida/bypass_l1l3.js) — the real attacker
    workflow — then launches the L4-specific attack.
  * Outcome is read from the device: 'succeeded' = the app's MainActivity stays resumed
    (attack not stopped); 'blocked' = the activity finished (app exited). Raw logcat for
    every attack is saved under results/raw/exp3_<attack>_<variant>/.
"""
import csv
import os
import subprocess
import sys
import time

import frida

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
RAW = os.path.join(PROJ, "results", "raw")
TBL = os.path.join(PROJ, "results", "tables")
APKDIR = os.path.join(PROJ, "apps", "Damn-Vulnerable-Bank", "DamnVulnerableBank",
                      "app", "build", "outputs", "apk")
BYPASS = os.path.join(HERE, "frida", "bypass_l1l3.js")
PKG = "com.app.damnvulnerablebank"
SERIAL = "emulator-5554"
APK = {"l1l3": f"{APKDIR}/l1l3/debug/app-l1l3-debug.apk",
       "l1l5": f"{APKDIR}/l1l5/debug/app-l1l5-debug.apk"}
RESIGNED = {}  # filled by resign_apks()

rows = [("attack", "variant", "layer_targeted", "outcome", "evidence_path", "notes")]


def adb(*args, dev=True):
    cmd = ["adb"] + (["-s", SERIAL] if dev else []) + list(args)
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60).stdout


def resumed_app():
    out = adb("shell", "dumpsys", "activity", "activities")
    for line in out.splitlines():
        if "mResumedActivity" in line:
            return PKG in line
    return False


def install(apk):
    adb("uninstall", PKG)
    return adb("install", "-r", "-g", apk)


def save_logcat(evdir, tag):
    os.makedirs(evdir, exist_ok=True)
    lc = adb("logcat", "-d")
    keep = [l for l in lc.splitlines() if any(k in l for k in
            ("RASP", "FRIDA CHECK", "RASP_L5", "Rooted", "Emulator", "Integrity"))]
    with open(os.path.join(evdir, f"{tag}_logcat.txt"), "w") as f:
        f.write("\n".join(keep) if keep else "(no RASP lines captured)\n")


def launch_plain():
    adb("logcat", "-c")
    adb("shell", "am", "start", "-W", "-n", f"{PKG}/.SplashScreen")
    time.sleep(6)


def launch_with_bypass():
    """Spawn the app under frida with the L1-L3 bypass, resume, settle."""
    adb("logcat", "-c")
    dev = frida.get_device(SERIAL, timeout=10)
    pid = dev.spawn([PKG])
    session = dev.attach(pid)
    script = session.create_script(open(BYPASS).read())
    log = []
    script.on("message", lambda m, d: log.append(m.get("payload", m)))
    script.load()
    dev.resume(pid)
    time.sleep(6)
    ok = resumed_app()
    try:
        session.detach()
    except Exception:
        pass
    return ok, log


def set_accessibility(on):
    if on:
        adb("shell", "settings", "put", "secure", "enabled_accessibility_services",
            "com.evil.overlay/.AccessibilityAbuseService")
        adb("shell", "settings", "put", "secure", "accessibility_enabled", "1")
    else:
        adb("shell", "settings", "delete", "secure", "enabled_accessibility_services")
        adb("shell", "settings", "put", "secure", "accessibility_enabled", "0")


def resign_apks():
    """Re-sign each variant APK with a fresh attacker key (simulates a repackaged /
    DEX-modified APK: modifying code forces a re-sign with a key the author doesn't hold)."""
    bt = os.path.expanduser("~/Library/Android/sdk/build-tools/34.0.0")
    ks = os.path.join(RAW, "exp3_dex_modification", "attacker.keystore")
    os.makedirs(os.path.dirname(ks), exist_ok=True)
    if not os.path.exists(ks):
        subprocess.run(["keytool", "-genkeypair", "-keystore", ks, "-alias", "attacker",
                        "-storepass", "attacker", "-keypass", "attacker", "-keyalg", "RSA",
                        "-keysize", "2048", "-validity", "365", "-dname", "CN=attacker"],
                       capture_output=True, text=True)
    for v, apk in APK.items():
        out = apk.replace(".apk", "-resigned.apk")
        subprocess.run([f"{bt}/apksigner", "sign", "--ks", ks, "--ks-pass", "pass:attacker",
                        "--key-pass", "pass:attacker", "--out", out, apk],
                       capture_output=True, text=True)
        RESIGNED[v] = out


def record(attack, variant, layer, outcome, evdir, notes):
    rows.append((attack, variant, layer, outcome, os.path.relpath(evdir, PROJ), notes))


# ---------------- attacks ----------------
def attack_frida_root_naive(variant):
    ev = os.path.join(RAW, f"exp3_frida_root_naive_{variant}")
    install(APK[variant])
    launch_plain()
    ok = resumed_app()
    save_logcat(ev, "naive")
    record("frida_root_detection", variant, "L1-L3", "blocked" if not ok else "succeeded", ev,
           "Naive attacker (frida-server running, no bypass): L1-L3 root/frida check "
           + ("fired -> app exited (blocked)." if not ok else "did NOT stop the app (succeeded)."))


def attack_frida_root_bypass(variant):
    ev = os.path.join(RAW, f"exp3_frida_root_bypass_{variant}")
    install(APK[variant])
    ok, log = launch_with_bypass()
    save_logcat(ev, "bypass")
    with open(os.path.join(ev, "frida_bypass_log.txt"), "w") as f:
        f.write("\n".join(str(x) for x in log))
    record("frida_root_bypass", variant, "L1-L3", "succeeded" if ok else "blocked", ev,
           "With frida hooking root/emulator/frida checks, the app "
           + ("ran (L1-L3 bypassed)." if ok else "still exited.")
           + " L4/L5 add no anti-Frida/anti-root beyond L1-L3.")


def attack_accessibility(variant):
    ev = os.path.join(RAW, f"exp3_accessibility_abuse_{variant}")
    install(APK[variant])
    set_accessibility(True)
    try:
        ok, log = launch_with_bypass()   # pass L1-L3 so L4 is the only thing left
    finally:
        pass
    save_logcat(ev, "accessibility")
    set_accessibility(False)
    record("accessibility_abuse", variant, "L4", "succeeded" if ok else "blocked", ev,
           "Accessibility service enabled (overlay/accessibility abuse), L1-L3 bypassed. "
           + ("L4 monitor absent -> abuse undetected (app ran)." if ok
              else "L4 Accessibility monitor detected it -> app exited (blocked)."))


def attack_dex_modification(variant):
    ev = os.path.join(RAW, f"exp3_dex_modification_{variant}")
    os.makedirs(ev, exist_ok=True)
    install(RESIGNED[variant])
    ok, log = launch_with_bypass()       # pass L1-L3 so L4 integrity is the only thing left
    save_logcat(ev, "dexmod")
    record("dex_modification", variant, "L4", "succeeded" if ok else "blocked", ev,
           "APK repackaged/re-signed with attacker key, L1-L3 bypassed. "
           + ("L4 integrity absent -> modified app ran." if ok
              else "L4 integrity (pinned signature) detected the new signer -> app exited (blocked)."))


def main():
    os.makedirs(TBL, exist_ok=True)
    resign_apks()
    for variant in ("l1l3", "l1l5"):
        attack_frida_root_naive(variant)
        attack_frida_root_bypass(variant)
        attack_accessibility(variant)
        attack_dex_modification(variant)
    # reset device to a clean app install
    install(APK["l1l3"])
    out = os.path.join(TBL, "exp3_rasp_effectiveness.csv")
    with open(out, "w", newline="") as f:
        csv.writer(f).writerows(rows)
    print(f"wrote {out}\n")
    for r in rows:
        print("  " + "  ".join(str(x).ljust(w) for x, w in
              zip(r, [22, 8, 12, 10, 36, 0]))[:160])


if __name__ == "__main__":
    main()
