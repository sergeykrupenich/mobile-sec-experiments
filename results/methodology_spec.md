# Audit methodology (arm 2 procedure) — anonymized

This is the author's structured **Android Mobile Audit Matrix** methodology, the procedure
executed in Experiment 1 arm 2. It is reconstructed from the author's own audit template.

> **Confidentiality:** the source document is a real, client-confidential bank audit. Its
> organization names, personnel, client identity, and specific confidential findings are
> **never** reproduced in this repository or any experiment output. Only the methodology
> structure (topics, weighting, scoring, deliverables) is reused here, applied to the
> intentionally-vulnerable open test apps.

## Phases (time allocation)

| Phase | Share | Purpose |
| --- | --- | --- |
| Environment setup | 5% | tooling, build, device/emulator readiness |
| Communication | 10% | scoping, clarifications, reporting hand-off |
| Audit | 85% | the eight-topic matrix evaluation below |

Per-app wall-clock time is recorded per phase (EXPERIMENTS.md requires per-phase timing).

## Eight audit topics (each with items)

1. **Code Quality** — code conventions; development principles (SOLID/KISS/DRY) & best practices; architecture conformance; codebase documentation; linter use.
2. **Architecture** — project structure; modules/solutions; frameworks & dependencies; navigation; reusable components.
3. **Security** — network interaction (SSL/TLS, transport crypto); local data storage (at-rest crypto); token handling (key/token storage in source/resources); access to user data (screen capture, clipboard); permission requests.
4. **Data Storage** — storage type choice; resource support scheme; caching.
5. **Error Handling** — crash reporting (Crashlytics); error handling coverage; logging.
6. **Testing** — unit tests; snapshot tests; UI tests; CI/CD automation.
7. **Support** — project documentation; repo workflow; code-style docs; templates.
8. **Performance** — memory; render speed/FPS; concurrency; artifact size; DB-query efficiency.

## Scoring (reproduces the author's weighted matrix)

Each item carries three weights:

- **Complexity** (topic-level): high = 3, middle = 2, low = 1.
- **Importance**: must = 9, good to have = 3, not required = 0.
- **Audit result**: corresponds = 9, could use some improvements = 6, partially = 3, doesn't correspond = 0.

Per topic: `target = Σ importance`, `achieved = Σ audit_result` (over `must`/`good-to-have` items).
Overall **Compliance %** = Σ achieved / Σ target across all topics.

## Deliverables per app (arm 2 output)

- `results/manual_audit/<app>_matrix.csv` — completed matrix: `topic, item, complexity, importance, audit_result, criteria, evidence_path, note`.
- Deviations described with evidence (code refs / screenshots), referencing the relevant standard.
- Improvement suggestions.
- Per-phase wall-clock time log.

## Reconciliation with Experiment 1 scoring (detection metrics)

EXPERIMENTS.md scores arm 2 by recall/precision/F1 against each app's documented
vulnerability list. Those lists are **security** issues, and automated scanners only address
security — so the detection comparison is computed over the **Security** topic (3.1–3.5) plus
any security-relevant Data-Storage/token items. Each such deviation is additionally tagged
with a MASVS domain (`MASVS-NETWORK/STORAGE/CRYPTO/AUTH/PLATFORM/CODE/RESILIENCE`) so it can
be mapped to ground-truth IDs.

The other seven topics (code quality, architecture, performance, etc.) are produced in full
as the audit's genuine output and demonstrate coverage **beyond** what scanners address; they
are reported as compliance scores, not as TP/FP/FN (scanners make no claim there).
