# Exp 3 app-side changes (Damn Vulnerable Bank fork)

`apps/` is gitignored (upstream clones), so the RASP experiment's app-side deltas are
preserved here for the paper and reproduction. They apply to
`apps/Damn-Vulnerable-Bank/DamnVulnerableBank/app/`.

- **build.gradle** — adds `productFlavors { baseline / l1l3 / l1l5 }` on dimension `rasp`,
  each setting `BuildConfig.RASP_L1L3/RASP_L4/RASP_L5` and the pinned `EXPECTED_SIG_SHA256`.
- **MainActivity.java** — wraps the shipped L1–L3 checks in `if (BuildConfig.RASP_L1L3)` and
  calls `RaspL4.enforce(this)` / `RaspL5.init(this)` under their flags.
- **RaspL4.java** — proposed L4: runtime integrity (pinned signing-cert SHA-256) + an
  Accessibility-service monitor. Fails closed and `finish()`es on violation.
- **RaspL5.java** — proposed L5: on-device behavioural anomaly monitor (novel-destination /
  replay-like transfer). Detection efficacy quantified offline in Experiment 5.

Build: `JAVA_HOME=/opt/homebrew/opt/openjdk@17 ./gradlew assembleBaselineDebug assembleL1l3Debug assembleL1l5Debug`.
