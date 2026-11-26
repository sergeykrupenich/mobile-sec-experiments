package com.app.damnvulnerablebank;

import android.content.Context;
import android.content.SharedPreferences;
import android.util.Log;

/**
 * RASP L5 (paper's proposed layer): on-device behavioural anomaly monitor.
 *
 * This is the in-app counterpart of the offline L5 detector evaluated in Experiment 5.
 * It keeps a tiny behavioural baseline on-device and flags sensitive actions that look
 * anomalous WITHOUT any server round-trip:
 *   - a transfer to a destination never seen before for this user, or
 *   - the same transfer (dest+amount) repeated within a short window (replay-like).
 *
 * It logs its verdict to logcat (tag "RASP_L5") and persists seen destinations in
 * SharedPreferences. Detection efficacy is quantified offline in Experiment 5
 * (results/tables/exp5_l5_detection.csv); in-app it raises a flag the UI can act on.
 */
public class RaspL5 {

    private static final String TAG = "RASP_L5";
    private static final String PREF = "rasp_l5";
    private static long lastTs = 0;
    private static String lastKey = "";

    public static void init(Context ctx) {
        Log.d(TAG, "L5 monitor initialised");
    }

    /** Called from the transfer flow. Returns true if the action looks anomalous. */
    public static boolean onTransfer(Context ctx, String toAccount, long amount) {
        SharedPreferences sp = ctx.getSharedPreferences(PREF, Context.MODE_PRIVATE);
        String key = toAccount + ":" + amount;
        long now = System.currentTimeMillis();

        boolean novelDest = !sp.contains("dest_" + toAccount);
        boolean replayLike = key.equals(lastKey) && (now - lastTs) < 5000;

        boolean anomalous = novelDest || replayLike;
        Log.d(TAG, "L5 transfer to=" + toAccount + " amount=" + amount
                + " novelDest=" + novelDest + " replayLike=" + replayLike
                + " -> anomalous=" + anomalous);

        sp.edit().putBoolean("dest_" + toAccount, true).apply();
        lastKey = key;
        lastTs = now;
        return anomalous;
    }
}
