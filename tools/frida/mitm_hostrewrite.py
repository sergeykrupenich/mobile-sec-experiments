"""mitmproxy addon: rewrite the emulator's host alias 10.0.2.2 -> 127.0.0.1 so the
host-side proxy can reach the local DVB backend. Lets the real APK (configured with
10.0.2.2:3000) complete the round-trip through mitmproxy for Exp 2 Phase C."""
def request(flow):
    if flow.request.host == "10.0.2.2" and flow.request.port == 3000:
        flow.request.host = "127.0.0.1"
