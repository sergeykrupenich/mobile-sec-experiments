# mobile-sec-experiments

Experimental validation for the paper **"Security of Android-Based Mobile Applications in
Banking and Financial Technology: Vulnerabilities, Audit Methodology, and AI Component
Risk"** (S. Krupenich), per the reviewer requests captured in `EXPERIMENTS.md`.

> **Integrity rules (from EXPERIMENTS.md §0):** every number comes from a real run; raw
> evidence is saved verbatim under `results/raw/`; weak/negative results are kept; the
> author's arm-3 audit is blind (see `results/manual_audit/README.md`); tool/SDK/image/commit
> versions are in `results/stand_config.md`. Nothing in `results/tables/` is estimated — a
> missing run is marked `NOT RUN`.

## Layout

```
apps/            cloned target apps (commit hashes in results/stand_config.md)
tools/           scanners, frida scripts, mitm scripts, helper scripts
ai/              AI assistant module + attack corpus (Exp 4/5)
results/
  raw/           verbatim logs, one timestamped subfolder per run  (git-ignored)
  tables/        final CSVs that feed the paper
  figures/       final charts
  stand_config.md
  manual_audit/  author's blind findings + sealed ground truth
```

## Experiments

| # | Topic | Device needed? | Status |
| --- | --- | --- | --- |
| 1 | Scanner vs agent-run methodology vs expert-verified | no | scaffolding |
| 2 | Network / API (TLS, JWT, MITM, replay) | yes (emulator) | pending |
| 3 | RASP L1–L3 vs L1–L5 (Frida, root bypass, overlay, overhead) | yes (rooted emulator) | pending |
| 4 | AI component security (prompt injection, RAG poisoning) | no (backend only) | **deferred — needs ANTHROPIC_API_KEY** |
| 5 | L5 anomaly detector offline check | no | deferred (depends on Exp 4 logs) |

## Environment decisions (this run)

- **Device:** a dedicated **rooted Android emulator** is the attack target for Exp 2/3. The
  author's physical Galaxy S21 (`SM-G991B`, not rooted) is used only for build/install
  sanity checks.
- **MobSF:** full MobSF needs Docker (author is installing Docker Desktop). Until then the
  automated-scanner arm uses `mobsfscan` + `semgrep` + `androguard`; MobSF-proper is wired
  in once Docker is available.
- **AI (Exp 4/5):** module + attack corpus are built, but the runs are **NOT RUN** until an
  Anthropic API key is provided.

## Reproduce

Setup and per-experiment commands are filled in here as each step is implemented and
verified. See `results/SUMMARY.md` (produced last) for the plain-language results walkthrough.
