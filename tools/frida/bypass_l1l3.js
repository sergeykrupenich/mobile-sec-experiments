/*
 * Exp 3 — frida bypass of the shipped L1-L3 RASP of Damn Vulnerable Bank.
 * Hooks the three defenses so an attacker "passes L1-L3", which is the precondition
 * for testing whether the proposed L4/L5 layers catch what gets through.
 *   - RootUtil.isDeviceRooted()      -> false
 *   - EmulatorDetectortest.isEmulator() -> false
 *   - FridaCheckJNI.fridaCheck()     -> 0 (native, called from Java)
 * Logs each neutralised check to the console so the harness can confirm the bypass ran.
 */
Java.perform(function () {
    try {
        var RootUtil = Java.use("com.app.damnvulnerablebank.RootUtil");
        RootUtil.isDeviceRooted.implementation = function () {
            console.log("[bypass] RootUtil.isDeviceRooted -> false");
            return false;
        };
    } catch (e) { console.log("[bypass] RootUtil hook failed: " + e); }

    try {
        var Emu = Java.use("com.app.damnvulnerablebank.EmulatorDetectortest");
        Emu.isEmulator.implementation = function () {
            console.log("[bypass] EmulatorDetectortest.isEmulator -> false");
            return false;
        };
    } catch (e) { console.log("[bypass] Emulator hook failed: " + e); }

    try {
        var Frida = Java.use("com.app.damnvulnerablebank.FridaCheckJNI");
        Frida.fridaCheck.implementation = function () {
            console.log("[bypass] FridaCheckJNI.fridaCheck -> 0");
            return 0;
        };
    } catch (e) { console.log("[bypass] Frida hook failed: " + e); }
});
