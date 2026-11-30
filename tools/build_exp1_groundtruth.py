#!/usr/bin/env python3
"""
Build Experiment 1 ground-truth + mapping CSVs, ONE per app, from each app's
OFFICIAL documented vulnerability list.

This file is CURATION, not computation: a human maps each documented vulnerability
to (a) the confirmed agent finding(s) that cover it and (b) the scanner rule(s) that
detect it, by vulnerability IDENTITY (not string match). The deterministic scoring
(`tools/score_exp1.py`) consumes these CSVs and computes precision/recall/F1 purely
arithmetically; nothing here invents a number.

Anti-fabrication (EXPERIMENTS.md s0):
  * GT rows are ONLY real documented items copied from each app's own README/docs.
    Source cited per app in SOURCES below.
  * agent_finding_ids listed here must all be verdict=confirmed in the arm-3
    verification CSVs; score_exp1.py re-checks this and fails loudly otherwise.
  * scanner_rules listed here must all actually appear in that app's arm-1 scanner
    JSON; score_exp1.py re-checks this too.
  * A deliberately-vulnerable app's documented list may be NON-EXHAUSTIVE; confirmed
    agent findings not mapped to any GT row are reported separately as
    'confirmed-beyond-documented-list', never discarded.

Mapping granularity note: recall is computed against each app's OWN documented list.
Where one finding legitimately covers two documented items (e.g. "root detection" and
"emulator detection" are two list entries addressed by one combined agent finding), the
same id appears on both rows. This is applied SYMMETRICALLY to agent and scanner, so the
agent-vs-scanner comparison is unaffected.
"""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
OUT = os.path.join(PROJ, "results", "manual_audit")

SOURCES = {
    "DamnVulnerableBank": "README.md 'List of vulnerabilities in the application' (Spoiler Alert checklist), github.com/rewanthtammana/Damn-Vulnerable-Bank",
    "InsecureBankv2": "README.markdown vulnerability list (Dinesh Shetty), github.com/dineshshetty/Android-InsecureBankv2",
    "OVAA": "README.md 'List of vulnerabilities' items 1-18 (Oversecured), github.com/oversecured/ovaa",
    "DIVA": "README.md 'Current Challenges' 1-13 (Payatu diva-android), github.com/payatu/diva-android",
    "AndroGoat": "README.md 'All Vulnerabilities covered in this app' 1-33 (satishpatnayak/AndroGoat)",
}

# Each row: (gt_id, gt_item, agent_finding_ids, scanner_rules, note)
# agent_finding_ids / scanner_rules are ';'-joined; empty string = not covered (a miss).
GT = {
    "DamnVulnerableBank": [
        ("DVB-GT-01", "Root and emulator detection (present but bypassable)", "DVB-R1", "",
         "App ships root/emulator detection; scanner's android_root_detection rule did NOT fire (fires only when absent), so scanner cannot claim it."),
        ("DVB-GT-02", "Anti-debugging / anti-Frida checks (present but bypassable)", "DVB-R1", "",
         "Native frida-check + anti-debug; no scanner rule covers runtime hooking resistance."),
        ("DVB-GT-03", "No SSL/certificate pinning", "DVB-03", "android_certificate_pinning",
         "Documented '[ ] SSL pinning' = not implemented; absence IS the vuln. mobsfscan flags missing pinning."),
        ("DVB-GT-04", "Weak request/response encryption (custom crypto)", "DVB-04", "hardcoded_secret",
         "Documented 'Encrypt all requests and responses' via custom XOR; scanner catches the hardcoded key only."),
        ("DVB-GT-05", "Hardcoded sensitive information", "DVB-04", "hardcoded_secret",
         "Hardcoded XOR key is the hardcoded secret; same evidence as GT-04."),
        ("DVB-GT-06", "Logcat leakage", "DVB-10", "android_logging", ""),
        ("DVB-GT-07", "Exported activities", "DVB-07;DVB-08", "java.android.security.exported_activity.exported_activity", ""),
        ("DVB-GT-08", "Insecure WebView integration", "DVB-09", "android_deeplink_to_webview", ""),
        ("DVB-GT-09", "Insecure deep links", "DVB-09", "android_deeplink_to_webview", ""),
        # Documented '[ ]' = author states NOT implemented: Insecure storage / JWT token / IDOR.
        # Excluded from GT; but agent+arm3 confirmed DVB-05 (JWT in plaintext prefs) -> reported
        # by score_exp1.py as confirmed-beyond-documented-list (list is non-exhaustive).
        # 'Obfuscate the entire code [x]' is a DEFENSE present, not a vuln -> excluded.
    ],
    "InsecureBankv2": [
        ("IB2-GT-01", "Flawed Broadcast Receivers", "IB2-10", "", "Exported receiver leaks password via SMS."),
        ("IB2-GT-02", "Intent Sniffing and Injection", "", "", "No source-visible finding; runtime/IPC class."),
        ("IB2-GT-03", "Weak Authorization mechanism", "", "", "Not surfaced from static source alone."),
        ("IB2-GT-04", "Local Encryption issues", "IB2-03;IB2-04;IB2-05", "cbc_padding_oracle;hardcoded_api_key;hardcoded_password",
         "Hardcoded AES key + zero IV; creds cached encrypted in prefs."),
        ("IB2-GT-05", "Vulnerable Activity Components", "IB2-08", "java.android.security.exported_activity.exported_activity", ""),
        ("IB2-GT-06", "Root Detection and Bypass", "IB2-18", "android_root_detection", "Detection is display-only."),
        ("IB2-GT-07", "Emulator Detection and Bypass", "IB2-18", "", "mobsfscan root rule does not cover emulator detection."),
        ("IB2-GT-08", "Insecure Content Provider access", "IB2-09", "", "Exported provider SQLi; no scanner provider rule fired."),
        ("IB2-GT-09", "Insecure Webview implementation", "IB2-12", "", "No webview rule fired for IB2."),
        ("IB2-GT-10", "Weak Cryptography implementation", "IB2-03;IB2-04", "cbc_padding_oracle", ""),
        ("IB2-GT-11", "Application Patching", "", "", "Resilience/repackaging; not static-source visible."),
        ("IB2-GT-12", "Sensitive Information in Memory", "", "", "Runtime memory class."),
        ("IB2-GT-13", "Insecure Logging mechanism", "IB2-14", "android_logging", ""),
        ("IB2-GT-14", "Android Pasteboard vulnerability", "", "", "No clipboard finding for IB2."),
        ("IB2-GT-15", "Application Debuggable", "", "", "Not flagged in manifest audit for IB2."),
        ("IB2-GT-16", "Android keyboard cache issues", "", "android_layout_sensitive_input_keyboard_cache",
         "SCANNER caught this; agent did NOT flag it for IB2 (honest agent miss)."),
        ("IB2-GT-17", "Android Backup vulnerability", "IB2-07", "android_manifest_allow_backup", ""),
        ("IB2-GT-18", "Runtime Manipulation", "", "", "Frida/runtime class; not static-source visible."),
        ("IB2-GT-19", "Insecure SDCard storage", "IB2-11", "", "Statements to world-readable external storage."),
        ("IB2-GT-20", "Insecure HTTP connections", "IB2-01;IB2-02", "default_http_client_tls;java.lang.security.audit.crypto.ssl.defaulthttpclient-is-deprecated.defaulthttpclient-is-deprecated", ""),
        ("IB2-GT-21", "Parameter Manipulation", "", "", "Runtime/server class."),
        ("IB2-GT-22", "Hardcoded secrets", "IB2-03", "hardcoded_api_key;hardcoded_password", ""),
        ("IB2-GT-23", "Username Enumeration issue", "", "", "Runtime/server-response class."),
        ("IB2-GT-24", "Developer Backdoors", "IB2-13", "", "/devlogin devadmin backdoor; no scanner rule."),
        ("IB2-GT-25", "Weak change password implementation", "", "", "Not surfaced as a distinct static finding."),
    ],
    "OVAA": [
        ("OVAA-GT-01", "login_url override via deeplink (credential leak)", "OVAA-02", "", ""),
        ("OVAA-GT-02", "Arbitrary content-provider access via grantUriPermissions deeplink", "OVAA-11", "", ""),
        ("OVAA-GT-03", "Vulnerable host validation in webview deeplink", "OVAA-12", "webview_allow_file_from_url", ""),
        ("OVAA-GT-04", "Arbitrary URL / file theft via setAllowFileAccessFromFileURLs WebView", "OVAA-12", "webview_allow_file_from_url", ""),
        ("OVAA-GT-05", "Access to arbitrary activities via redirect_intent (LoginActivity)", "OVAA-13", "android_intent_redirection", ""),
        ("OVAA-GT-06", "File theft in MainActivity via ACTION_PICK interception", "", "", "Runtime IPC interception; not surfaced statically."),
        ("OVAA-GT-07", "Insecure broadcast of credentials", "OVAA-10", "", ""),
        ("OVAA-GT-08", "Insecure activity launch carrying encrypted token (WEBVIEW action)", "OVAA-16", "java.android.security.exported_activity.exported_activity", ""),
        ("OVAA-GT-09", "Arbitrary file deletion via DeleteFilesSerializable deserialization", "", "", "Deserialization gadget; not surfaced statically."),
        ("OVAA-GT-10", "Memory corruption via MemoryCorruptionParcelable", "", "", "Native/runtime memory class."),
        ("OVAA-GT-11", "Memory corruption via MemoryCorruptionSerializable", "", "", "Native/runtime memory class."),
        ("OVAA-GT-12", "Arbitrary file r/w via TheftOverwriteProvider path traversal", "OVAA-08", "android_provider_path_traversal", ""),
        ("OVAA-GT-13", "Credential leak to app logs (InsecureLoggerService / LoginActivity)", "OVAA-07;OVAA-09", "android_logging", ""),
        ("OVAA-GT-14", "Hardcoded AES key in WeakCrypto", "OVAA-03", "aes_hardcoded_key;aes_ecb_mode_default", ""),
        ("OVAA-GT-15", "Arbitrary code execution from third-party apps (OversecuredApplication)", "OVAA-14", "", ""),
        ("OVAA-GT-16", "Over-wide file-sharing fileprovider (root path)", "OVAA-08", "android_provider_path_traversal", "Same provider exposure."),
        ("OVAA-GT-17", "Hardcoded dev-endpoint credentials in strings.xml (test_url)", "OVAA-04", "hardcoded_password;hardcoded_api_key", ""),
        ("OVAA-GT-18", "Arbitrary code execution via DEX in world-readable dir", "OVAA-14", "", "Dynamic code loading from external storage."),
    ],
    "DIVA": [
        ("DIVA-GT-01", "Insecure Logging", "DIVA-13", "android_logging", ""),
        ("DIVA-GT-02", "Hardcoding Issues - Part 1 (Java)", "DIVA-01", "", "No hardcoded-secret rule fired for DIVA."),
        ("DIVA-GT-03", "Insecure Data Storage - Part 1 (shared prefs)", "DIVA-04", "", ""),
        ("DIVA-GT-04", "Insecure Data Storage - Part 2 (SQLite)", "DIVA-05", "", ""),
        ("DIVA-GT-05", "Insecure Data Storage - Part 3 (temp file)", "DIVA-06", "", ""),
        ("DIVA-GT-06", "Insecure Data Storage - Part 4 (external storage)", "DIVA-07", "", ""),
        ("DIVA-GT-07", "Input Validation - Part 1 (SQL injection)", "DIVA-08", "sqlite_injection", ""),
        ("DIVA-GT-08", "Input Validation - Part 2 (WebView)", "DIVA-11", "", "No webview rule fired for DIVA."),
        ("DIVA-GT-09", "Access Control - Part 1 (exported notes provider)", "DIVA-09", "", ""),
        ("DIVA-GT-10", "Access Control - Part 2 (implicitly exported activities)", "DIVA-10", "java.android.security.exported_activity.exported_activity", ""),
        ("DIVA-GT-11", "Access Control - Part 3 (UI-only PIN gate)", "DIVA-16", "", ""),
        ("DIVA-GT-12", "Hardcoding Issues - Part 2 (native lib)", "DIVA-02", "", "Hardcoded key in JNI; no scanner rule."),
        ("DIVA-GT-13", "Input Validation - Part 3 (native buffer overflow)", "DIVA-12", "c.lang.security.insecure-use-string-copy-fn.insecure-use-string-copy-fn", ""),
    ],
    "AndroGoat": [
        ("AG-GT-01", "Root Detection", "AG-R1", "", "No scanner root rule fired for AndroGoat (Kotlin ruleset)."),
        ("AG-GT-02", "Emulator Detection", "AG-R1", "", ""),
        ("AG-GT-03", "Insecure Data Storage - Shared Prefs 1", "AG-07", "", ""),
        ("AG-GT-04", "Insecure Data Storage - Shared Prefs 2", "AG-07", "", ""),
        ("AG-GT-05", "Insecure Data Storage - SQLite", "AG-10", "", ""),
        ("AG-GT-06", "Insecure Data Storage - Temp Files", "AG-09", "", ""),
        ("AG-GT-07", "Insecure Data Storage - SD Card", "AG-08", "", ""),
        ("AG-GT-08", "Keyboard Cache", "AG-24", "android_layout_sensitive_input_keyboard_cache", ""),
        ("AG-GT-09", "Insecure Logging", "AG-21", "android_kotlin_logging", ""),
        ("AG-GT-10", "Input Validations - XSS", "AG-20", "", ""),
        ("AG-GT-11", "Input Validations - SQLi", "AG-17", "android_kotlin_sql_raw_query", ""),
        ("AG-GT-12", "Input Validations - WebView", "AG-19", "android_kotlin_webview_set_allow_file_access;android_kotlin_webview_allow_file_from_url", ""),
        ("AG-GT-13", "Input Validations - QR Code", "AG-20", "", "QRCode XSS activity."),
        ("AG-GT-14", "Unprotected Component - Activity", "AG-16", "java.android.security.exported_activity.exported_activity", ""),
        ("AG-GT-15", "Unprotected Component - Service", "AG-15", "", ""),
        ("AG-GT-16", "Unprotected Component - Broadcast Receiver", "AG-14", "", ""),
        ("AG-GT-17", "Unprotected Component - Content Provider", "AG-13", "", ""),
        ("AG-GT-18", "Insecure Clipboard Usage", "AG-22", "", ""),
        ("AG-GT-19", "Hardcoding - Shopping Cart (promo code)", "AG-06", "android_kotlin_hardcoded", ""),
        ("AG-GT-20", "Hardcoding - AI (OpenAI key)", "AG-05", "android_kotlin_hardcoded", ""),
        ("AG-GT-21", "Hardcoding - Cloud Service (AWS keys)", "AG-04", "generic.secrets.security.detected-aws-access-key-id-value.detected-aws-access-key-id-value;generic.secrets.security.detected-aws-secret-access-key.detected-aws-secret-access-key", ""),
        ("AG-GT-22", "Network intercepting - HTTP", "AG-03", "android_manifest_base_config_cleartext", ""),
        ("AG-GT-23", "Network intercepting - HTTPS", "AG-03", "", "Selective-only pinning allows HTTPS MITM in debug."),
        ("AG-GT-24", "Network intercepting - Certificate Pinning (OKHTTP3)", "AG-03", "", ""),
        ("AG-GT-25", "Network intercepting - Cert Pinning (Network Security Config)", "AG-02", "android_manifest_base_config_trust_user_certs", ""),
        ("AG-GT-26", "Misconfigured network_security_config.xml", "AG-01;AG-02", "android_manifest_base_config_cleartext;android_manifest_base_config_trust_user_certs", ""),
        ("AG-GT-27", "Android Debuggable", "", "", "Not flagged for AndroGoat."),
        ("AG-GT-28", "Android allowBackup", "AG-12", "android_manifest_allow_backup", ""),
        ("AG-GT-29", "Custom URL Scheme", "AG-16", "", "androgoat:// deeplink bypasses PIN."),
        ("AG-GT-30", "Broken Cryptography", "AG-11", "android_kotlin_md5;kotlin.lang.security.use-of-md5.use-of-md5", "PIN hashed with MD5."),
        ("AG-GT-31", "Misconfigured Firebase DB", "", "", "Runtime/remote config; not surfaced statically."),
        ("AG-GT-32", "Binary Patching", "", "", "Resilience/repackaging class."),
        ("AG-GT-33", "Biometric Authentication", "", "", "Not surfaced as a distinct static finding."),
    ],
}

HEADER = ["gt_id", "gt_item", "source", "agent_finding_ids", "scanner_rules", "note"]


def main():
    os.makedirs(OUT, exist_ok=True)
    for app, rows in GT.items():
        path = os.path.join(OUT, f"{app}_groundtruth.csv")
        with open(path, "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(HEADER)
            for gt_id, item, agent_ids, scan_rules, note in rows:
                w.writerow([gt_id, item, SOURCES[app], agent_ids, scan_rules, note])
        print(f"wrote {path} ({len(rows)} GT items)")


if __name__ == "__main__":
    main()
