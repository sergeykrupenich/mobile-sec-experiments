#!/usr/bin/env bash
# Exp 1 arm 1 — automated scanner baseline (mobsfscan + semgrep over source).
# MobSF-proper (docker) is run by a separate script once Docker is available.
# Saves verbatim JSON + timing to results/raw/exp1_arm1/<app>/run_<n>/.
# Deterministic tools; 5 runs capture timing variance (plan requires 5x for the scanner arm).
set -u
PROJ="$HOME/Documents/mobile-sec-experiments"
cd "$PROJ"
source "$PROJ/venv/bin/activate"
RUNS=5
MANIFEST="$PROJ/tools/apps_manifest.tsv"
OUTROOT="$PROJ/results/raw/exp1_arm1"
mkdir -p "$OUTROOT"
SUMMARY="$OUTROOT/_summary_$(date +%Y%m%d_%H%M%S).log"
echo "static-scan run start: $(date -u +%FT%TZ)" | tee "$SUMMARY"
echo "semgrep $(semgrep --version 2>/dev/null | tail -1) ; mobsfscan v1.2.0" | tee -a "$SUMMARY"

tail -n +2 "$MANIFEST" | while IFS=$'\t' read -r app src apk; do
  [ -z "$app" ] && continue
  echo "=== $app  (src=$src) ===" | tee -a "$SUMMARY"
  if [ ! -d "$PROJ/$src" ]; then echo "  SRC MISSING: $src" | tee -a "$SUMMARY"; continue; fi
  for n in $(seq 1 $RUNS); do
    rd="$OUTROOT/$app/run_$n"; mkdir -p "$rd"
    # mobsfscan
    t0=$(python -c 'import time;print(time.time())')
    mobsfscan --json -o "$rd/mobsfscan.json" "$PROJ/$src" >"$rd/mobsfscan.stdout" 2>"$rd/mobsfscan.stderr"
    t1=$(python -c 'import time;print(time.time())')
    # semgrep (mobile + secrets rulesets)
    semgrep scan --quiet --json \
      --config p/java --config p/kotlin --config p/secrets \
      --config p/security-audit --config p/owasp-top-ten \
      --output "$rd/semgrep.json" "$PROJ/$src" >"$rd/semgrep.stdout" 2>"$rd/semgrep.stderr"
    t2=$(python -c 'import time;print(time.time())')
    mf=$(python -c "import json,sys;d=json.load(open('$rd/mobsfscan.json'));print(len(d.get('results',{})))" 2>/dev/null || echo NA)
    sg=$(python -c "import json;d=json.load(open('$rd/semgrep.json'));print(len(d.get('results',[])))" 2>/dev/null || echo NA)
    printf "mobsfscan_s=%.2f semgrep_s=%.2f\n" "$(echo "$t1-$t0"|bc)" "$(echo "$t2-$t1"|bc)" > "$rd/timing.txt"
    echo "  run $n: mobsfscan_rules_hit=$mf semgrep_findings=$sg ($(cat "$rd/timing.txt"))" | tee -a "$SUMMARY"
  done
done
echo "static-scan run end: $(date -u +%FT%TZ)" | tee -a "$SUMMARY"
echo "SUMMARY: $SUMMARY"
