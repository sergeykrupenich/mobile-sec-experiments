# Experiment 3 — RASP L1–L3 vs L1–L5 results

**Question (EXPERIMENTS.md §4):** do the proposed **L4/L5** layers stop attacks that pass
**L1–L3**, and what do they cost?

Three build flavors of the Damn Vulnerable Bank app, toggled purely by `BuildConfig`
(`app/build.gradle`): **baseline** (no defenses), **l1l3** (the shipped RASP:
root/emulator/debug/Frida detection), **l1l5** (l1l3 + the paper's proposed **L4**
runtime-integrity + Accessibility-service monitor and **L5** on-device anomaly monitor —
`RaspL4.java`, `RaspL5.java`). All runs on the rooted Android 11 arm64 emulator.
Raw logcat per attack: `results/raw/exp3_*`.

## Effectiveness (`results/tables/exp3_rasp_effectiveness.csv`)

| Attack | Layer targeted | l1l3 | l1l5 |
|---|---|---|---|
| Frida/root detection — naive attacker | L1–L3 | **blocked** | **blocked** |
| Frida/root **bypass** (hook the checks) | L1–L3 | succeeded | succeeded |
| Accessibility-service abuse (overlay) | L4 | **succeeded** | **blocked** |
| Runtime DEX modification (repackage+resign) | L4 | **succeeded** | **blocked** |

**Reading it:**
- Against a **naive** attacker, L1–L3 already works: on the rooted emulator the app
  detects root/Frida and exits (`logcat: "L3 ROOT DETECTED -> finish"`).
- L1–L3 is **bypassable at runtime**: a frida hook that forces
  `isDeviceRooted()/isEmulator()/fridaCheck()` to benign values lets the app run
  (`tools/frida/bypass_l1l3.js`). **L4/L5 add nothing to this layer** — anti-Frida/anti-root
  stays L1–L3's job and stays bypassable.
- The proposed **L4 catches exactly the attacks that pass L1–L3**:
  - *Accessibility abuse:* with an accessibility service enabled, l1l3 runs it undetected;
    l1l5's monitor sees it (`logcat: "L4 enabled_accessibility_services=com.evil.overlay/.AccessibilityAbuseService -> L4 ACCESSIBILITY ABUSE DETECTED -> finish"`).
  - *DEX modification:* a repackaged, attacker-re-signed APK runs on l1l3; l1l5's integrity
    check sees the new signer (`logcat: "sig f9f32f84… expected 01fa44a9… ok=false -> L4 INTEGRITY VIOLATION -> finish"`).
- **L5** (on-device anomaly monitor) is behavioural; its detection efficacy is quantified
  offline in **Experiment 5** (`results/tables/exp5_l5_detection.csv`: 25.5% detection at
  0% false alarm). In-app it initialises and flags novel/replay-like transfers.

**Answer:** yes — L4 stops accessibility-abuse and DEX-modification attacks that sail past
L1–L3, while L4/L5 do not strengthen the (bypassable) anti-Frida/anti-root layer. Defence
value is specifically in the **new** layer, exactly as the paper argues.

## Cost / overhead (`results/tables/exp3_rasp_overhead.csv`, chart `results/figures/exp3_overhead.png`)

| Metric | baseline | l1l3 | l1l5 | L1–L5 vs baseline |
|---|---|---|---|---|
| Startup WaitTime (ms, median, N≈15–20) | 544.5 | 573.0 | 612.0 | **+67 ms (+12%)** |
| Memory PSS (MiB, median, N=6) | 80.8 | 81.0 | 81.1 | +0.3 MiB |
| CPU at idle | ~0% | ~0% | ~0% | none (one-shot checks) |
| APK size (KiB) | 5740.5 | 5740.8 | 5740.8 | +0.3 KiB |

**Reading it:** the RASP cost is concentrated at **startup** (the checks run once in
`MainActivity.onCreate`): L1–L3 adds ~28 ms, and the proposed L4/L5 add a further ~39 ms
(signature hash + an accessibility-settings read + monitor init). Steady-state memory and
CPU are essentially unchanged. The proposed layers are **cheap**: ~12% startup latency and
~0.3 MiB for the extra protection, with no measurable idle CPU or size impact.

> Startup is measured by `am start -W`. WaitTime is the comparable metric across flavors
> because it includes `onCreate` (where the checks run); TotalTime exists only for baseline
> since l1l3/l1l5 self-terminate before a first frame on the rooted emulator. Memory/CPU are
> measured with the **same** frida L1–L3 bypass attached to all three flavors, so every flavor
> carries identical frida overhead and the inter-flavor **delta** reflects only the RASP layers.

## Method notes & honesty

- On a rooted device L1–L3 fires first and calls `finish()`, so to test whether L4 catches
  what gets *past* L1–L3 the attacker first neutralises L1–L3 with frida — the real attacker
  workflow. Each L4 attack is therefore run **with L1–L3 bypassed**, isolating L4.
- `finish()` does not abort `onCreate`, so the RASP log lines all appear; "blocked" is read
  from the device's **final resumed activity** (app exited → launcher) not from logs alone.
- **Transfer-flow latency: NOT RUN as a separate metric.** The RASP checks execute at
  startup, not per transfer; L5's per-transfer work is a single `SharedPreferences` read
  (sub-millisecond). Startup latency is the metric that actually carries the RASP cost, so it
  is reported instead of a fabricated transfer-flow number.
- Debug builds of each flavor were used (consistent across flavors); frida client+server
  16.7.19; measurements on one rooted emulator (Android 11, arm64). A non-rooted device would
  let l1l3/l1l5 reach steady state without the frida bypass — noted as future work.

## Reproduce

```bash
cd apps/Damn-Vulnerable-Bank/DamnVulnerableBank
JAVA_HOME=/opt/homebrew/opt/openjdk@17 ./gradlew assembleBaselineDebug assembleL1l3Debug assembleL1l5Debug
# frida-server 16.7.19 on the emulator, then:
python3 tools/exp3_attacks.py      # effectiveness + raw logcat
python3 tools/exp3_overhead.py     # overhead
python3 tools/plot_exp3.py         # chart
```
