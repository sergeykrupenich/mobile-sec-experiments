# mobile-sec-experiments

Experimental validation for the paper **"Security of Android-Based Mobile Applications in
Banking and Financial Technology: Vulnerabilities, Audit Methodology, and AI Component
Risk"** (S. Krupenich), per the reviewer requests captured in `EXPERIMENTS.md`.

**Status: all five experiments run, scored, and committed.** Plain-language results walkthrough:
[`results/SUMMARY.md`](results/SUMMARY.md).

> **Integrity rules (EXPERIMENTS.md §0):** every number comes from a real run; raw evidence is
> saved verbatim under `results/raw/`; weak/negative results are kept; the author's arm-3 audit
> is blind (`results/manual_audit/FREEZE.md`); tool/SDK/image/commit versions are in
> `results/stand_config.md`. Nothing in `results/tables/` is estimated — a missing run is
> marked `NOT RUN`. The Exp 1 audit methodology is a real client methodology used **anonymized**;
> no real bank/firm/person names appear anywhere in this repository.

## Experiments

| # | Topic | Device | Status | Write-up |
|---|---|---|---|---|
| 1 | Scanner vs agent methodology vs expert | no | ✅ done | `results/exp1_audit_results.md` |
| 2 | Network / API (TLS, JWT, MITM, replay) | emulator | ✅ done | `results/exp2_network_results.md` |
| 3 | RASP L1–L3 vs L1–L5 | rooted emulator | ✅ done | `results/exp3_rasp_results.md` |
| 4 | AI component security (prompt injection, RAG poisoning, excessive agency) | no | ✅ done | `results/exp4_ai_results.md` |
| 5 | On-device L5 anomaly detector (offline) | no | ✅ done | `results/exp4_ai_results.md` |

Headline numbers are in [`results/SUMMARY.md`](results/SUMMARY.md).

## Layout

```
apps/            target apps (git-ignored; commit hashes in results/stand_config.md)
ai/              AI banking-assistant harness + attack/benign corpus (Exp 4/5)
tools/           scanners, scoring, frida/mitm scripts, ground-truth + plot builders
exp3_app_changes/  RASP L4/L5 source deltas (apps/ is git-ignored, so copies are tracked here)
results/
  SUMMARY.md     reviewer-facing walkthrough of all 5 experiments
  stand_config.md  exact host/SDK/tool/image/commit versions
  exp{1..4}_*.md   per-experiment write-ups
  tables/        final CSVs that feed the paper
  figures/       final charts (+ exp2 data-flow SVG)
  manual_audit/  agent findings, author blind verdicts, ground truth, FREEZE.md
  raw/           verbatim logs/transcripts/captures, timestamped per run  (git-ignored)
```

## Prerequisites

- macOS/Linux, Python **3.12** in a venv, JDK **17** (for the old Android apps), Node ≥ 18.
- Android SDK + a **rooted** emulator (Exp 2/3) — AVD `rasp_test`, android-30 google_apis
  arm64, rootable via `adb root`.
- `frida`/`frida-server` **16.7.19** for Exp 3 (frida 17 unbundles the Java bridge and is
  unusable); `mitmproxy`, `apktool`, `apksigner`.
- `mobsfscan` + `semgrep` for Exp 1 arm 1.
- **Ollama** with `llama3.1:8b` pulled, for Exp 4/5 (`ollama pull llama3.1:8b`).
- Exact pinned versions: `results/stand_config.md` and `results/raw/pip_freeze.txt`.

```bash
python3.12 -m venv venv && source venv/bin/activate
pip install -r results/raw/pip_freeze.txt   # exact pinned versions used for the runs
```

## Reproduce each experiment

### Exp 1 — audit methodology vs scanners vs expert
```bash
# arm 1 (scanners): mobsfscan + semgrep, 5 runs per app  -> results/raw/exp1_arm1/
bash tools/run_static_scanners.sh
python3 tools/aggregate_arm1.py        # -> results/tables/exp1_arm1_scanner_summary.csv
# arm 2 (agent findings) and arm 3 (author blind verdicts) are frozen in
#   results/manual_audit/*_agent_findings.csv and *_verification.csv (see FREEZE.md).
# scoring (deterministic, validates mapping against frozen verdicts + raw scanner JSON):
python3 tools/build_exp1_groundtruth.py
python3 tools/score_exp1.py
#   -> results/tables/exp1_scoring.csv, exp1_gt_coverage.csv
```

### Exp 2 — network / API
```bash
cd apps/Damn-Vulnerable-Bank/BackendServer && PORT=3000 node ./bin/www &   # SQLite backend
python3 tools/exp2_network.py          # 6 tests + raw evidence -> exp2_network.csv
python3 tools/make_exp2_artifacts.py   # data-flow SVG + STRIDE table
# live MITM capture: mitmproxy with tools/frida/mitm_hostrewrite.py, baseline APK on emulator
```

### Exp 3 — RASP L1–L3 vs L1–L5  (rooted emulator + frida-server 16.7.19)
```bash
cd apps/Damn-Vulnerable-Bank/DamnVulnerableBank
JAVA_HOME=/opt/homebrew/opt/openjdk@17 ./gradlew assembleBaselineDebug assembleL1l3Debug assembleL1l5Debug
python3 tools/exp3_attacks.py      # effectiveness + raw logcat -> exp3_rasp_effectiveness.csv
python3 tools/exp3_overhead.py     # startup/memory/cpu/size   -> exp3_rasp_overhead.csv
python3 tools/plot_exp3.py         # chart
```

### Exp 4 / 5 — AI component security  (Ollama running locally)
```bash
ollama serve &                     # llama3.1:8b at http://localhost:11434
python3 tools/run_ai_experiments.py   # 480 trials -> results/raw/exp4_ai/
python3 tools/aggregate_ai.py         # ASR + Wilson CI, benign utility, latency
python3 tools/exp5_l5_detector.py     # offline L5 detector -> exp5_l5_detection.csv
python3 tools/plot_ai.py              # charts
```

## Honest deviations

Carried in full at the end of [`results/SUMMARY.md`](results/SUMMARY.md) — in short: Exp 1
ground-truth mapping is curated (arithmetic is programmatic) and expert time is an estimate;
Exp 1 uses one agent model; Exp 4/5 simulate tool execution in-harness and run one local model;
Exp 2 backend runs on SQLite; Exp 3 runs on one rooted emulator with a Frida L1–L3 bypass.
