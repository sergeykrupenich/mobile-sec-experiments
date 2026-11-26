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

## Arm-3 freeze commit

(to be filled after the author completes verification)
