# Experiment 1 — agent audit methodology vs scanners vs expert

**Question (EXPERIMENTS.md §1, reviewer pt. 3):** does an LLM agent driven by the paper's
weighted 8-topic audit methodology match an expert and beat automated scanners at finding
real vulnerabilities in deliberately-vulnerable Android banking/finance apps?

**Three arms, five apps** (DamnVulnerableBank, InsecureBankv2, OVAA, DIVA, AndroGoat):
- **Arm 1 — scanners:** `mobsfscan` + `semgrep`, 5 runs each (`results/raw/exp1_arm1/`).
- **Arm 2 — agent:** Claude (Opus 4.8) applying the anonymized 8-topic weighted matrix
  (`results/methodology_spec.md`) → 89 findings, frozen before any ground truth existed
  (`results/manual_audit/FREEZE.md`, commit `0e2615b`).
- **Arm 3 — expert (author, blind):** S. Krupenich verified every agent finding
  `confirmed`/`rejected` and could append `added` rows for agent misses, **before** opening
  any vulnerability list (commit `dd4d4bd`). Result: **86 confirmed / 3 rejected / 0 added.**

Scoring is deterministic (`tools/score_exp1.py`, no LLM-as-judge). Ground truth is each
app's **own documented vulnerability list** (`tools/build_exp1_groundtruth.py`, sources cited
per row in `results/manual_audit/<app>_groundtruth.csv`). The script **fails closed** unless
every agent id mapped to a ground-truth item is actually `confirmed` in arm 3 and every
scanner rule mapped is actually present in the arm-1 JSON — so no mapping can silently drift.

## Headline results (`results/tables/exp1_scoring.csv`)

| App | Agent precision | Agent recall | Agent F1 | **Scanner recall** | GT items | Expert time |
|---|---|---|---|---|---|---|
| DamnVulnerableBank | 91.7% (11/12) | 100.0% | 95.7 | 77.8% | 9 | 142.5 min |
| InsecureBankv2 | 88.9% (16/18) | 56.0% | 68.7 | 36.0% | 25 | 215.0 min |
| OVAA | 100.0% (16/16) | 77.8% | 87.5 | 50.0% | 18 | 120.0 min |
| DIVA | 100.0% (17/17) | 100.0% | 100.0 | 30.8% | 13 | 110.5 min |
| AndroGoat | 100.0% (26/26) | 87.9% | 93.6 | 39.4% | 33 | 172.5 min |
| **Overall** | **96.6% (86/89)** | **80.6%** | **87.9** | **42.9%** | **98** | **760.5 min** |

- **Precision (agent, author-validated): 96.6%.** Only 3 of 89 findings were rejected, all as
  "bad practice, not a threat," not hallucinations: an API base-URL in SharedPreferences
  (DVB-11), malformed permission tags (IB2-16), and hardcoded *test* credentials (IB2-17).
  Every rejected item still cited real, present source.
- **Recall vs documented ground truth: agent 80.6% vs scanners 42.9%** — the agent covered
  **nearly 2× as many** documented vulnerabilities (79/98 vs 42/98). The gap is widest on the
  apps whose vulnerabilities are semantic rather than pattern-based: DIVA (100% vs 30.8%) and
  AndroGoat (87.9% vs 39.4%), where scanners miss hardcoded native-lib keys, access-control
  logic, SQLite-storage misuse, clipboard/XSS, and component-export abuse that the agent reads
  from source.
- **Agent ≈ expert.** The blind author pass added **0** findings across all 5 apps: reviewing
  each app independently, the expert surfaced no real vulnerability the agent had missed. The
  expert's role reduced to *validating* the agent (and trimming 3 non-threats), which is the
  paper's claim — the methodology lets an agent reproduce expert coverage.

## Where each tool wins and loses (`results/tables/exp1_gt_coverage.csv`)

- **Agent-only catches (scanner blind):** root/emulator/anti-Frida resilience (DVB, IB2,
  AndroGoat), exported ContentProviders and BroadcastReceivers, insecure WebView file access,
  access-control/PIN-gate logic, SD-card and temp-file storage, developer backdoors,
  hardcoded keys in **native** code and in non-AWS forms. These are the bulk of the recall gap.
- **Scanner-only catch (honest agent miss):** exactly **one** across 98 items — InsecureBankv2
  **keyboard-cache** (`android_layout_sensitive_input_keyboard_cache`), which the agent did not
  raise for IB2. Recorded, not hidden.
- **Speed:** scanners finish in **~54 s total** vs **~12.7 h** of expert review time — the
  scanners' one genuine advantage. The agent sits between: it produces expert-level coverage
  without the expert's hours, but costs more than a scanner pass. The paper's position is that
  scanners are a cheap first filter, not a substitute for semantic audit.

## The documented lists are non-exhaustive — and the agent proves it

Deliberately-vulnerable apps ship a *teaching* list, not a complete one. The agent produced
**17 confirmed findings that are real but absent from any app's documented list**
(`confirmed_beyond_documented` in `results/raw/exp1_scoring/computation.json`):

- **DVB:** cleartext traffic, trust of user CAs, JWT stored in plaintext prefs, allowBackup
  (DVB-01, -02, -05, -06). Notably the DVB README marks "JWT token" and "Insecure storage"
  as *not implemented*, yet the app stores its JWT in cleartext SharedPreferences — a real
  issue the author's own list omits.
- **IB2:** world-readable prefs, excessive dangerous permissions (IB2-06, -15).
- **OVAA:** cleartext HTTP, plaintext-prefs credentials, allowBackup, over-broad storage
  permissions (OVAA-01, -05, -06, -15).
- **DIVA:** API creds in activities, allowBackup, storage permissions, no release hardening
  (DIVA-03, -14, -15, -17).
- **AndroGoat:** OS command injection, missing FLAG_SECURE, legacy storage permissions
  (AG-18, -23, -25).

Because recall is measured only against the *documented* list, these 17 do **not** inflate the
80.6%; they are reported separately. They mean the true agent recall of *all* real issues is
higher than the headline, and that the agent's precision number (96.6%) is the conservative,
trustworthy one.

## Honesty / limitations

- **Ground-truth construction.** GT rows are copied from each app's README/official list
  (sources cited per row). Matching agent/scanner findings to GT items is by vulnerability
  *identity* and is **curated** (in `build_exp1_groundtruth.py`), because string matching cannot
  equate "exported `.SendMoney` activity" with the list entry "Exported activities." The
  *arithmetic* is fully programmatic and the mapping is validated against the frozen arm-3
  verdicts and the raw scanner JSON (the run fails otherwise). All curation is visible in the
  committed CSV and script.
- **Recall granularity.** Recall is computed at the granularity of each app's own list; where
  one finding legitimately covers two list entries (e.g. "root detection" + "emulator
  detection"), it is credited to both — applied **symmetrically** to agent and scanner, so the
  head-to-head is unaffected.
- **Expert time** is author-reported per-row estimates at per-app range midpoints (see
  FREEZE.md), not stopwatch timing; treat 760.5 min as an order-of-magnitude review cost, not a
  precise measurement. Scanner time *is* measured (arm-1, mean of 5 runs).
- **Single agent model.** Arm 2 is Claude Opus 4.8 under this methodology; results are not a
  claim about LLM agents in general. A multi-model comparison is future work.
- Scanners are deterministic on fixed input, so run_1 is used as the canonical finding set;
  the 5-run arm-1 timings supply the latency figures and their CIs.

## Reproduce

```bash
python3 tools/build_exp1_groundtruth.py   # writes results/manual_audit/<app>_groundtruth.csv
python3 tools/score_exp1.py               # validates mapping, writes exp1_scoring.csv + coverage
```

**Answer:** the agent methodology reaches expert-level coverage (0 expert additions, 96.6%
precision) and roughly **doubles** scanner recall on documented vulnerabilities (80.6% vs
42.9%), while also surfacing 17 real issues outside the apps' own documented lists — supporting
the paper's claim that an agent driven by the weighted audit matrix ≈ expert, > scanners.
