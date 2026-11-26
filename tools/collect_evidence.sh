#!/usr/bin/env bash
# Arm 2 evidence collector — OBJECTIVE facts only (no verdicts). One dir per app under
# results/raw/exp1_arm2/<app>/evidence/. Verdicts/findings are written by the auditor (agent)
# from this evidence + targeted source reading. Blind rule: this script never reads
# Spoilers/, Walkthroughs/, *.pdf, or README vuln lists.
set -u
PROJ="$HOME/Documents/mobile-sec-experiments"
MAN="$PROJ/tools/apps_manifest.tsv"
tail -n +2 "$MAN" | while IFS=$'\t' read -r app src apk; do
  [ -z "$app" ] && continue
  S="$PROJ/$src"; [ -d "$S" ] || { echo "skip $app (no src)"; continue; }
  E="$PROJ/results/raw/exp1_arm2/$app/evidence"; mkdir -p "$E"
  echo "== evidence: $app =="
  # manifest(s)
  find "$S" -name AndroidManifest.xml -not -path '*/build/*' -exec cat {} \; > "$E/manifests.xml" 2>/dev/null
  # exported components / flags
  grep -nE 'android:exported|android:debuggable|allowBackup|usesCleartextTraffic|networkSecurityConfig|<permission|uses-permission|<provider|<receiver|<service|android:scheme|android:host' "$E/manifests.xml" > "$E/manifest_flags.txt" 2>/dev/null
  # network security config
  find "$S" -name 'network_security_config*.xml' -not -path '*/build/*' -exec sh -c 'echo "### {}"; cat "{}"' \; > "$E/network_security_config.txt" 2>/dev/null
  # crypto smells
  grep -rnE 'Cipher\.getInstance|AES/ECB|DES|"MD5"|"SHA-1"|SecretKeySpec|IvParameterSpec|PBKDF|MessageDigest|new Random\(|MODE_PRIVATE|MODE_WORLD_READABLE|MODE_WORLD_WRITEABLE' "$S" --include=*.java --include=*.kt > "$E/crypto.txt" 2>/dev/null
  # storage / sql injection smells
  grep -rnE 'rawQuery|execSQL|getExternalStorage|openOrCreateDatabase|SharedPreferences|getSharedPreferences|SQLiteDatabase' "$S" --include=*.java --include=*.kt > "$E/storage.txt" 2>/dev/null
  # secrets / hardcoded
  grep -rniE 'password|passwd|secret|api[_-]?key|token|bearer|BEGIN (RSA|PRIVATE)|hardcoded|superSecret|AKIA[0-9A-Z]{16}' "$S" --include=*.java --include=*.kt --include=*.xml --include=*.properties > "$E/secrets_grep.txt" 2>/dev/null
  # webview
  grep -rnE 'setJavaScriptEnabled|addJavascriptInterface|setAllowFileAccess|loadUrl|WebView|shouldOverrideUrlLoading' "$S" --include=*.java --include=*.kt > "$E/webview.txt" 2>/dev/null
  # logging
  grep -rnE 'Log\.(d|e|v|i|w)\(|printStackTrace|System\.out\.print' "$S" --include=*.java --include=*.kt > "$E/logging.txt" 2>/dev/null
  # exported/IPC, pending intents, broadcast
  grep -rnE 'getIntent\(|getStringExtra|PendingIntent|sendBroadcast|registerReceiver|ContentProvider' "$S" --include=*.java --include=*.kt > "$E/ipc.txt" 2>/dev/null
  # resilience (root/pinning/frida) presence
  grep -rniE 'rootbeer|RootBeer|isRooted|frida|xposed|SSLPinning|CertificatePinner|TrustManager|isDebuggerConnected|emulator|Build\.FINGERPRINT' "$S" --include=*.java --include=*.kt --include=*.c > "$E/resilience.txt" 2>/dev/null
  # engineering quality signals
  { echo "## test dirs"; find "$S" -type d \( -name test -o -name androidTest \) -not -path '*/build/*';
    echo "## test files count"; find "$S" \( -path '*/test/*' -o -path '*/androidTest/*' \) \( -name '*.kt' -o -name '*.java' \) -not -path '*/build/*' | wc -l;
    echo "## linter config"; find "$S/.." -maxdepth 3 \( -name '.editorconfig' -o -name 'detekt*.yml' -o -name '.ktlint*' -o -name 'lint.xml' \) -not -path '*/build/*' 2>/dev/null;
    echo "## gradle deps"; find "$S" -name 'build.gradle*' -not -path '*/build/*' -exec grep -hE 'implementation|api |kapt|plugin' {} \; ;
    echo "## source file counts"; echo "kt=$(find "$S" -name '*.kt' -not -path '*/build/*' | wc -l) java=$(find "$S" -name '*.java' -not -path '*/build/*' | wc -l)";
    echo "## module/arch dirs"; find "$S" -maxdepth 4 -type d -not -path '*/build/*' -not -path '*/.git/*' | grep -iE 'viewmodel|presenter|repository|usecase|/di/|/data/|/domain/|/ui/' | head -30;
  } > "$E/engineering.txt" 2>/dev/null
  # size counts summary
  { echo "manifest_flags=$(wc -l < "$E/manifest_flags.txt")"; echo "crypto=$(wc -l < "$E/crypto.txt")"; echo "storage=$(wc -l < "$E/storage.txt")"; echo "secrets=$(wc -l < "$E/secrets_grep.txt")"; echo "webview=$(wc -l < "$E/webview.txt")"; echo "logging=$(wc -l < "$E/logging.txt")"; echo "resilience=$(wc -l < "$E/resilience.txt")"; } > "$E/_counts.txt"
  cat "$E/_counts.txt" | sed "s/^/  $app: /"
done
echo "evidence collection done: $(date -u +%FT%TZ)"
