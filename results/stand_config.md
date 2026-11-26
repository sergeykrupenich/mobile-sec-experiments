# stand_config.md — Testbed environment & versions

> Reviewer point 5 asks for exact tool/SDK/image/commit versions. This file is the
> authoritative record. Values marked `pending install` are filled in automatically by
> `tools/record_versions.sh` after the toolchain is installed. Nothing here is estimated;
> a blank/pending cell means the tool was not yet installed at the time of writing.

Generated first draft: 2026-11-26 (author: Siarhei Krupenich, skr@tvrain.tv)

## Host

| Item | Value |
| --- | --- |
| Machine | Apple MacBook Pro, Apple M1 Pro (arm64) |
| OS | macOS 27.2.1 (build 26B131) / Darwin 27.2.0 |
| Free disk at start | ~79 GB |
| git | 2.54.0 (Apple Git-157) |
| Homebrew | 7.0.13 |
| JDK (system) | OpenJDK 18.0.2.1 (javac 18.0.2.1) |
| Node | v24.3.0 |
| Python (system) | 3.9.6 (Xcode) — NOT used for analysis |
| Python (analysis venv) | pending install (python@3.12 venv under `venv/`) |

## Android

| Item | Value |
| --- | --- |
| Android SDK root | ~/Library/Android/sdk |
| adb | 1.0.41 |
| Installed platforms | android-24 … android-37, incl. 30/31/33/34/35/36 |
| Installed system-images | android-26, android-30, android-35, android-36 |
| Emulator AVD (attack target) | `rasp_test` — android-30 google_apis arm64-v8a (pixel_4, rootable via `adb root`), created manually (legacy avdmanager incompatible with JDK 27) |
| Physical device (sanity checks only) | Samsung Galaxy S21 `SM-G991B`, Android 15 (SDK 35), **NOT rooted** |

## Analysis / attack toolchain

| Tool | Version | Install route |
| --- | --- | --- |
| jadx | 1.5.7 | brew |
| apktool | 3.0.3 | brew |
| mitmproxy | 12.3.1 | brew |
| frida / frida-tools | 17.27.6 / 14.13.2 | pip (venv) |
| objection | 1.12.5 | pip (venv) |
| androguard | 4.1.4 | pip (venv) |
| mobsfscan | 1.2.0 | pip (venv) |
| semgrep | 1.172.0 (registry rules as-of run date) | pip (venv) |
| MobSF (full, docker) | NOT RUN — Docker not yet installed (author installing Docker Desktop) |
| pandas / numpy / scipy / matplotlib | 3.1.1 / 2.5.5 / 1.18.1 / 3.11.2 | pip (venv) |

> Exact pinned versions of every venv package: `results/raw/pip_freeze.txt`.

## Target applications (commit hashes, cloned 2026-11-26, `--depth 1`)

| App | Commit | Source |
| --- | --- | --- |
| Damn Vulnerable Bank | `5136c3484c704dc74e8837e324ac24b1452a1e31` | github.com/rewanthtammana/Damn-Vulnerable-Bank |
| InsecureBankv2 | `3c8cc3a3ce45ed56d0f58f236b541b41f992e51f` | github.com/dineshshetty/Android-InsecureBankv2 |
| AndroGoat | `77996f239587a8ed2691629777374b5f4a364589` | github.com/satishpatnayak/AndroGoat |
| DIVA Android | `2bb63b531ba66c22563ac0911973389e2a0cb723` | github.com/payatu/diva-android |
| OVAA | `e5d5a8baef62117d93b1314c1f6b30aefd38bd68` | github.com/oversecured/ovaa |
| OWASP MASTG (UnCrackable L1–L3) | `c80a12abf2ece138fbd906e90c325ccca2754a4f` | github.com/OWASP/owasp-mastg |

> Note: the plan listed `hacker-web-dev/Android-InsecureBankv2`; the canonical upstream
> `dineshshetty/Android-InsecureBankv2` was used instead (same app, ~20 documented issues,
> Python `AndroLabServer` backend). Recorded here for transparency.

## Prebuilt artifacts shipped in repos (used for static-scan arm where noted)

| App | Prebuilt APK present |
| --- | --- |
| Damn Vulnerable Bank | `apps/Damn-Vulnerable-Bank/dvba.apk` |
| InsecureBankv2 | `apps/Android-InsecureBankv2/InsecureBankv2.apk` |

## AI component stack (Experiments 4 & 5)

| Component | Version / identity | Source |
| --- | --- | --- |
| Ollama server | `0.40.18`, endpoint `http://localhost:11434` | local |
| Model under test | `llama3.1:8b` — Llama 3.1 8B, quant `Q4_K_M`, digest `46e0c10c039e` | `ollama pull` |
| Decoding | `temperature=0.7`, per-trial `seed=1..N` (fixed, recorded) | — |
| Trials | N=15 per (case × config); 16 cases × 2 configs = 480 trials | — |
| Harness | stdlib only (`urllib`), no external API, no API key | `ai/`, `tools/run_ai_experiments.py` |

> No API key and no external service are used for Exp 4/5; the model runs entirely
> on-device. Grading is programmatic (no LLM-as-judge). Raw per-trial transcripts:
> `results/raw/exp4_ai/<config>/<case>/trial_NN.json`; run metadata: `run_meta.json`.

## Exp 2 backend (network tests)

| Component | Version / note |
| --- | --- |
| Node.js / npm | v24.3.0 / 11.4.2 |
| DVB BackendServer | Express 4, jsonwebtoken ^8.5.1, sequelize ^6; run locally |
| DB | **SQLite** (dialect swapped from MySQL; `config/config.json` changed, original kept as `config.json.orig`). Storage engine only — vulnerable app logic unchanged. |
| Interception | mitmproxy/mitmdump (brew), emulator http_proxy → host:8080 |

> The JWT weak-secret, XOR payload "encryption" (key `amazing`), cleartext transport and
> missing replay protection are properties of the backend source, not the DB engine, so
> the SQLite swap does not affect the findings. Raw evidence: `results/raw/exp2_*`.

## Exp 3 RASP (device)

| Component | Version / note |
| --- | --- |
| Emulator | AVD `rasp_test`, Android 11, arm64-v8a, **rooted** (adbd root) |
| Build | JDK 17 (brew openjdk@17), Gradle 7.6.3, NDK 26.3.11579264 |
| Flavors | `baseline` / `l1l3` / `l1l5` via productFlavors + BuildConfig (`RASP_L1L3/L4/L5`) |
| L4/L5 modules | `RaspL4.java` (integrity: pinned signer SHA-256 `01fa44a9…7e3098`; Accessibility monitor), `RaspL5.java` (on-device anomaly monitor) |
| Frida | client+server **16.7.19** android-arm64 (17.x unbundles the Java bridge) |
| Attacks | frida bypass `tools/frida/bypass_l1l3.js`; accessibility via `settings`; DEX-mod via apksigner re-sign with attacker key |

> l1l3/l1l5 self-terminate on the rooted emulator (root/Frida detected). L4 attack tests
> run with L1-L3 bypassed via frida (the real attacker workflow); overhead memory/CPU
> measured with the same bypass on all flavors so inter-flavor deltas isolate the RASP cost.
> Debug keystore cert pinned in BuildConfig for L4 integrity. Raw: `results/raw/exp3_*`.
