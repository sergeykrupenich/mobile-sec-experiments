package com.app.damnvulnerablebank;

import android.app.Activity;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.provider.Settings;
import android.util.Log;
import android.widget.Toast;

import java.security.MessageDigest;

/**
 * RASP L4 (paper's proposed layer): runtime integrity + Accessibility-service monitor.
 *
 *  - Integrity: hashes the running APK's signing certificate and compares it to the
 *    value pinned at build time (BuildConfig.EXPECTED_SIG_SHA256). A repackaged /
 *    DEX-modified APK must be re-signed with a different key, so the hash changes and
 *    this trips — catching the "runtime code/DEX modification" attack that L1-L3 ignore.
 *
 *  - Accessibility monitor: reads the set of enabled accessibility services. A malicious
 *    overlay / Accessibility-abuse app must register such a service; L1-L3 never look, so
 *    this is the layer that sees it. Any enabled service that is not on the allowlist
 *    (empty here) is treated as hostile.
 *
 * Both are deterministic and log their verdict to logcat (tag "RASP") so the Exp 3
 * harness can read blocked/allowed from raw logcat.
 */
public class RaspL4 {

    private static final String TAG = "RASP";

    public static void enforce(Activity act) {
        boolean integrityOk = checkIntegrity(act);
        boolean accessibilityClean = checkAccessibility(act);
        if (!integrityOk) {
            Log.d(TAG, "L4 INTEGRITY VIOLATION -> finish");
            Toast.makeText(act.getApplicationContext(), "Integrity check failed", Toast.LENGTH_SHORT).show();
            act.finish();
            return;
        }
        if (!accessibilityClean) {
            Log.d(TAG, "L4 ACCESSIBILITY ABUSE DETECTED -> finish");
            Toast.makeText(act.getApplicationContext(), "Unsafe accessibility service active", Toast.LENGTH_SHORT).show();
            act.finish();
            return;
        }
        Log.d(TAG, "L4 OK (integrity + accessibility clean)");
    }

    private static boolean checkIntegrity(Activity act) {
        try {
            PackageManager pm = act.getPackageManager();
            @SuppressWarnings("deprecation")
            Signature[] sigs = pm.getPackageInfo(act.getPackageName(),
                    PackageManager.GET_SIGNATURES).signatures;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] dig = md.digest(sigs[0].toByteArray());
            StringBuilder sb = new StringBuilder();
            for (byte b : dig) sb.append(String.format("%02x", b));
            String actual = sb.toString();
            boolean ok = actual.equalsIgnoreCase(BuildConfig.EXPECTED_SIG_SHA256);
            Log.d(TAG, "L4 integrity sig=" + actual + " expected=" + BuildConfig.EXPECTED_SIG_SHA256 + " ok=" + ok);
            return ok;
        } catch (Exception e) {
            Log.d(TAG, "L4 integrity check error: " + e);
            return false; // fail closed
        }
    }

    private static boolean checkAccessibility(Activity act) {
        try {
            String enabled = Settings.Secure.getString(
                    act.getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            Log.d(TAG, "L4 enabled_accessibility_services=" + enabled);
            if (enabled == null || enabled.trim().isEmpty()) {
                return true; // none active
            }
            // allowlist is empty: any active accessibility service is treated as hostile
            return false;
        } catch (Exception e) {
            Log.d(TAG, "L4 accessibility check error: " + e);
            return true; // do not hard-fail the app on a read error
        }
    }
}
