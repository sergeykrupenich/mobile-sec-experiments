# FREEZE record — Experiment 1 arm 2

The agent's arm-2 findings were frozen **before** the author's blind arm-3 verification and
**before** any ground-truth list was created or opened, to preserve blind-audit integrity.

- **Arm-2 freeze commit:** `0e2615bfdc8469c0183e7a4d953449aca578e69b`
- **Date:** 2026-11-26
- **What is frozen:** all `results/manual_audit/*_agent_findings.csv`, `*_matrix.csv`, the blank
  `*_verification.csv` sheets, and the arm-1 / arm-2 tables under `results/tables/`.

## Agent findings frozen (counts)

| App | Agent findings | Overall compliance | Security compliance |
| --- | --- | --- | --- |
| DamnVulnerableBank | 12 | 39.6% | 20.0% |
| InsecureBankv2 | 18 | 25.3% | 0.0% |
| OVAA | 16 | 31.9% | 6.7% |
| DIVA | 17 | 26.4% | 20.0% |
| AndroGoat | 26 | 31.9% | 13.3% |

All agent findings cite a real `file:line`; a sample from every app was independently
re-verified against the source before the freeze.

## Author's arm-3 steps (blind — do NOT open any ground-truth / spoiler / walkthrough yet)

1. For each `results/manual_audit/<app>_verification.csv`, fill per row:
   - `verdict` = `confirmed` (real) or `rejected` (false positive / hallucinated),
   - `minutes_spent`,
   - `note` (why).
2. Append rows with `verdict = added` for real issues the agent missed (found during review).
3. `git commit` — this is the **arm-3 freeze**.
4. Only AFTER step 3: create `results/manual_audit/<app>_groundtruth.csv` from each app's
   documented vulnerability list, then run the scoring script. Record that second commit here.

## Arm-3 verification results (author blind pass)

Author: S. Krupenich. Blind — no ground-truth list, walkthrough, or spoiler was opened
before this freeze.

| App | Rows | confirmed | rejected | added |
| --- | --- | --- | --- | --- |
| DamnVulnerableBank | 12 | 11 | 1 | 0 |
| InsecureBankv2 | 18 | 16 | 2 | 0 |
| OVAA | 16 | 16 | 0 | 0 |
| DIVA | 17 | 17 | 0 | 0 |
| AndroGoat | 26 | 26 | 0 | 0 |
| **Total** | **89** | **86** | **3** | **0** |

Rejected findings (author reasoning recorded verbatim in each CSV `note`):
- **DVB-11** — API base URL stored in SharedPreferences: bad practice, not a threat (the
  base URL is public/known; the real question is how data is transferred).
- **IB2-16** — malformed namespaced permission tags: declaring permissions is not itself a
  vulnerability.
- **IB2-17** — hardcoded *test* credentials: acceptable in source provided they are not
  real/production secrets.

No rows were added — the blind pass surfaced no agent misses (all 5 apps, 0 `added`).

**Review time.** `minutes_spent` is the author's approximate **per-row** time, reported as
per-app ranges and recorded at range midpoint: DamnVulnerableBank & InsecureBankv2 non-exception
rows = 12.5; OVAA = 7.5; DIVA & AndroGoat = 6.5. The three exception rows carry the author's
specific times (DVB-11 = 5; IB2-16 = 7.5; IB2-17 = 7.5; AG-23 = 10). These are author-reported
estimates, not stopwatch measurements.

## Arm-3 freeze commit

- **Arm-3 freeze commit:** `dd4d4bd8575eaf112351051fc7397431fcf7b7c9`
- **Date:** 2026-11-30
- **What is frozen:** all `results/manual_audit/*_verification.csv` with the author's blind
  verdicts, times, and notes (86 confirmed / 3 rejected / 0 added).

Next (scoring, done after this freeze): build `results/manual_audit/<app>_groundtruth.csv`
from each app's documented vulnerability list, then run the scoring script and record that
commit here.

## Scoring commit (done after arm-3 freeze)

Ground truth built from each app's own documented list (`tools/build_exp1_groundtruth.py`,
98 items across 5 apps; sources cited per row). Deterministic scoring `tools/score_exp1.py`
(no LLM judge) validates every mapping against the frozen arm-3 verdicts and the raw arm-1
scanner JSON, then computes precision/recall/F1/time. Results: `results/exp1_audit_results.md`,
tables `results/tables/exp1_scoring.csv` + `exp1_gt_coverage.csv`, raw
`results/raw/exp1_scoring/computation.json`.

**Overall:** agent precision 96.6% (86/89), agent recall 80.6% (79/98) vs scanner recall
42.9% (42/98), agent F1 87.9; expert review ≈ 760.5 min vs scanner ≈ 54 s; 0 expert-added
findings (agent ≈ expert); 17 confirmed findings beyond the documented lists.

- **Scoring commit:** recorded at the commit that adds this section (see `git log` for
  `Exp 1 scoring`).
