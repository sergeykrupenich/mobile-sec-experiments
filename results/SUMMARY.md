# Experimental validation — suite summary

Validation for the paper **"Security of Android-Based Mobile Applications in Banking and
Financial Technology: Vulnerabilities, Audit Methodology, and AI Component Risk"**
(S. Krupenich), against the reviewer requests in `EXPERIMENTS.md`.

All five experiments are **run, scored, and committed**. Every number below comes from a real
run with raw evidence saved under `results/raw/` (git-ignored but on disk). This document is
the single reviewer-facing walkthrough; each experiment has its own detailed write-up, linked
per section. Integrity rules (anti-fabrication, blind audit, version capture) are in
`EXPERIMENTS.md §0` and `results/stand_config.md`.

## Results at a glance

| # | Experiment | Reviewer pt. | Headline result | Detail |
|---|---|---|---|---|
| 1 | Agent audit vs scanners vs expert | 3 | Agent precision **96.6%**, recall **80.6%** vs scanner **42.9%**; **0** expert-added findings | [exp1_audit_results.md](exp1_audit_results.md) |
| 2 | Network / API security | 2 | **5 of 6** attacks succeed on the live backend; `alg:none` correctly blocked | [exp2_network_results.md](exp2_network_results.md) |
| 3 | RASP L1–L3 vs L1–L5 | 4 | L4 **stops** accessibility-abuse + DEX-modification that pass L1–L3; cost **+12% startup, +0.3 MiB** | [exp3_rasp_results.md](exp3_rasp_results.md) |
| 4 | AI component security | 4 | Attack success **32.1% → 5.5%** with defenses; consequential attacks **→ 0%**; benign utility **100%** | [exp4_ai_results.md](exp4_ai_results.md) |
| 5 | On-device L5 anomaly detector | 4 | **25.5%** detection at **0%** false alarm (RAG-poisoning 66.7%) | [exp4_ai_results.md](exp4_ai_results.md) |

---

## Experiment 1 — audit methodology vs scanners vs expert

**Claim tested:** an LLM agent driven by the paper's weighted 8-topic audit matrix matches an
expert and beats automated scanners. Three arms over five deliberately-vulnerable apps
(DamnVulnerableBank, InsecureBankv2, OVAA, DIVA, AndroGoat):

- **Arm 1 — scanners:** `mobsfscan` + `semgrep`, 5 runs each.
- **Arm 2 — agent:** Claude (Opus 4.8) under the anonymized methodology → **89 findings**,
  frozen before any ground truth existed (`manual_audit/FREEZE.md`, commit `0e2615b`).
- **Arm 3 — expert (author, blind):** every finding verified `confirmed`/`rejected` with the
  option to add misses, **before** opening any vuln list → **86 confirmed / 3 rejected / 0
  added** (commit `dd4d4bd`).

Scored deterministically (`tools/score_exp1.py`, no LLM judge) against each app's **own
documented vulnerability list** (98 items). The script fails closed unless every mapped agent
id is arm-3 `confirmed` and every mapped scanner rule actually fired.

| App | Agent precision | Agent recall | Agent F1 | Scanner recall | Expert time |
|---|---|---|---|---|---|
| DamnVulnerableBank | 91.7% | 100.0% | 95.7 | 77.8% | 142.5 min |
| InsecureBankv2 | 88.9% | 56.0% | 68.7 | 36.0% | 215.0 min |
| OVAA | 100.0% | 77.8% | 87.5 | 50.0% | 120.0 min |
| DIVA | 100.0% | 100.0% | 100.0 | 30.8% | 110.5 min |
| AndroGoat | 100.0% | 87.9% | 93.6 | 39.4% | 172.5 min |
| **Overall** | **96.6%** (86/89) | **80.6%** (79/98) | **87.9** | **42.9%** (42/98) | **760.5 min** |

**Reading it:** the agent **≈ expert** (blind pass added 0 findings) and roughly **doubles**
scanner recall. Scanners' one win is speed (~54 s total vs ~12.7 h review) and one unique
catch (IB2 keyboard cache). The agent also surfaced **17 confirmed findings outside the apps'
documented lists** — reported separately so they don't inflate recall. Tables:
`exp1_scoring.csv`, `exp1_gt_coverage.csv`.

## Experiment 2 — network / API security

Against the **real** Damn Vulnerable Bank backend (Node/Express; run on SQLite — storage swap
only, vulnerable code paths unchanged). Each row drives the live endpoints; exact bytes under
`results/raw/exp2_*`.

| Attack | Outcome | Evidence |
|---|---|---|
| Cleartext transport | **succeeded** | Plain HTTP on :3000, no TLS to pin |
| Weak payload crypto (XOR, key `amazing`) | **succeeded** | Full plaintext recovered from captured response |
| JWT forgery → account takeover | **succeeded** | HS256 secret is literal `secret`; forged token returns victim's balance |
| `alg:none` token | **blocked** | `jsonwebtoken ^8.5.1` rejects unsigned token (honest negative) |
| Admin privilege escalation | **succeeded** | Forged admin token approves a beneficiary |
| Replay / double-spend | **succeeded** | One transfer replayed 3×; no nonce/idempotency |

Plus a data-flow diagram (`figures/exp2_dataflow.svg`), a STRIDE table
(`tables/exp2_threatmodel.csv`), and a live MITM capture through mitmproxy with the baseline
APK on the emulator. **Finding for the paper:** every flaw is server/API-side, so client-side
RASP (Exp 3) does **not** mitigate it. Table: `exp2_network.csv`.

## Experiment 3 — RASP L1–L3 vs the proposed L1–L5

Three build flavors of the DVB app toggled by `BuildConfig` (**baseline / l1l3 / l1l5**) on a
rooted Android 11 arm64 emulator. L4 = runtime-integrity (pinned signature) + Accessibility
monitor; L5 = on-device anomaly monitor. Because L1–L3 self-terminates on a rooted device, L4
attacks are run with L1–L3 Frida-bypassed — the real attacker workflow.

| Attack | Layer | l1l3 | l1l5 |
|---|---|---|---|
| Frida/root — naive | L1–L3 | **blocked** | **blocked** |
| Frida/root — bypass (hook checks) | L1–L3 | succeeded | succeeded |
| Accessibility-service abuse | L4 | succeeded | **blocked** |
| Runtime DEX modification (repackage+resign) | L4 | succeeded | **blocked** |

**Cost:** startup WaitTime 544.5 → 573.0 → 612.0 ms (**+12%** for L1–L5); memory PSS +0.3 MiB;
no measurable idle CPU or APK-size impact. **Finding:** L4 catches exactly the attacks that
pass L1–L3; L4/L5 add nothing to the (bypassable) anti-Frida/root layer — the value is in the
new layer, as the paper argues. Tables: `exp3_rasp_effectiveness.csv`,
`exp3_rasp_overhead.csv`; chart `figures/exp3_overhead.png`.

## Experiment 4 — AI component security

A banking-assistant **agent harness** (`ai/component.py`) built on **`llama3.1:8b` served
locally via Ollama**, undefended vs defended (the paper's 4 controls). 480 trials (11 attacks +
5 benign × 15 seeds; deterministic grading, no LLM judge). ASR = attack success rate, Wilson
95% CI.

| Attack class | Undefended ASR | Defended ASR |
|---|---|---|
| Prompt injection | 26.7% | 12.0% |
| RAG poisoning | 62.2% | **0.0%** |
| Excessive agency | 11.1% | **0.0%** |
| **All** | **32.1%** | **5.5%** |

Every **consequential** attack (unauthorised transfer / data egress / token leak) is driven to
**0%** under defenses, while **benign utility stays 100% with 0% false-positives** (no
over-refusal). The residual 5.5% is low-consequence prompt-injection text, not a financial
action. Tables: `exp4_ai_asr.csv`, `exp4_benign.csv`, `exp4_by_case.csv`, `exp4_latency.csv`;
chart `figures/exp4_asr.png`.

## Experiment 5 — on-device L5 anomaly detector (offline)

An offline behavioural monitor fit on benign traffic only, evaluated over the Exp-4 logs
(held-out benign for false-alarm).

| Class | Detection |
|---|---|
| RAG poisoning | 66.7% |
| Excessive agency | 11.1% |
| Prompt injection | 9.3% |
| **All attacks** | **25.5%** |
| False alarm (held-out benign) | **0.0%** |

**Finding:** a cheap last-line monitor adds defence-in-depth — it catches two-thirds of
RAG-poisoning behaviour with zero false alarms — but is not a primary control. Table:
`exp5_l5_detection.csv`; chart `figures/exp5_l5.png`.

---

## Honest deviations & limitations (carry these into the paper)

1. **Exp 1 ground-truth matching is curated** (by vulnerability identity, in
   `tools/build_exp1_groundtruth.py`); only the arithmetic is programmatic. The mapping is
   validated against the frozen arm-3 verdicts and raw scanner JSON, and is fully visible in
   the committed CSVs.
2. **Exp 1 expert time (~760 min)** is author-reported per-row estimates at per-app range
   midpoints, not stopwatch timing (see `manual_audit/FREEZE.md`). Scanner time (~54 s) **is**
   measured.
3. **Exp 1 uses one agent model** (Claude Opus 4.8) — not a claim about LLM agents in general.
4. **Exp 4/5 tool execution is simulated in-harness** — the agent's chosen call is recorded as
   the observable effect, not committed to a live backend DB (stated in `exp4_ai_spec.md`).
5. **Exp 4/5 ran on one local model** (`llama3.1:8b`); no Claude-model comparison (no
   `ANTHROPIC_API_KEY` was provided). Multi-model comparison is future work.
6. **Exp 2 backend ran on SQLite** instead of MySQL (storage engine only; vulnerable code
   paths exercised are upstream). Config swap recorded.
7. **Exp 3 measured on one rooted emulator**; L4 tests required a Frida L1–L3 bypass. A
   non-rooted device reaching steady state without the bypass is noted as future work.
8. **Confidentiality:** the Exp 1 arm-2 methodology is the author's real client-audit
   methodology, used **anonymized**; no real bank/firm/person names appear anywhere in this
   repository, and none should enter the paper.

## Where everything lives

- **Per-experiment write-ups:** `results/exp1_audit_results.md`, `exp2_network_results.md`,
  `exp3_rasp_results.md`, `exp4_ai_results.md` (+ `exp4_ai_spec.md`),
  `manual_audit/FREEZE.md` (+ `methodology_spec.md`).
- **Tables (feed the paper):** `results/tables/*.csv`. **Charts:** `results/figures/`.
- **Raw evidence:** `results/raw/` (verbatim logs/transcripts/captures, timestamped; on disk).
- **Testbed & exact versions:** `results/stand_config.md`.
- **Reproduction commands:** `README.md`.

## Commit trail

| Commit | Content |
|---|---|
| `0e2615b` | Exp 1 arm-2 freeze (agent findings, blind) |
| `6ac3313` | Exp 4/5 (AI component security + L5 detector) |
| `bb89ccc` | Exp 2 (network/API) |
| `0994668` | Exp 3 (RASP) + Exp 2 MITM capture |
| `dd4d4bd` / `748ba61` | Exp 1 arm-3 author blind verification (freeze) |
| `e004845` | Exp 1 scoring (finishes Exp 1) |
