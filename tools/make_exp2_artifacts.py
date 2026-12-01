#!/usr/bin/env python3
"""Build Exp 2 paper artifacts from OBSERVED backend behaviour:
  - results/figures/exp2_dataflow.svg  (client -> API -> DB, trust boundaries, flaws)
  - results/tables/exp2_threatmodel.csv (STRIDE table for this channel)
These summarise the real findings produced by tools/exp2_network.py."""
import csv
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PROJ = os.path.dirname(HERE)
FIG = os.path.join(PROJ, "results", "figures")
TBL = os.path.join(PROJ, "results", "tables")

SVG = r'''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 900 470" font-family="Helvetica,Arial,sans-serif">
  <style>
    .box{fill:#ffffff;stroke:#333;stroke-width:1.5;rx:8}
    .lbl{font-size:13px;fill:#111;font-weight:bold}
    .sub{font-size:10.5px;fill:#444}
    .flow{stroke:#111;stroke-width:2;fill:none;marker-end:url(#a)}
    .flowt{font-size:10px;fill:#111;font-weight:bold}
    .tb{fill:none;stroke:#c0392b;stroke-width:1.5;stroke-dasharray:6 4}
    .tbl{font-size:10.5px;fill:#c0392b;font-weight:bold}
    .flaw{font-size:10px;fill:#c0392b}
    .store{fill:#f4f4f4;stroke:#333;stroke-width:1.5}
  </style>
  <defs><marker id="a" markerWidth="10" markerHeight="10" refX="8" refY="3" orient="auto">
    <path d="M0,0 L8,3 L0,6 Z" fill="#111"/></marker></defs>
  <text x="20" y="26" font-size="16" font-weight="bold">Exp 2 — Damn Vulnerable Bank data flow (client -> API -> DB), observed</text>

  <!-- trust boundary: device -->
  <rect class="tb" x="18" y="48" width="250" height="360"/>
  <text class="tbl" x="28" y="66">Untrusted device (attacker-controlled)</text>

  <!-- mobile client -->
  <rect class="box" x="40" y="90" width="200" height="90" rx="8"/>
  <text class="lbl" x="56" y="116">Android client</text>
  <text class="sub" x="56" y="134">DamnVulnerableBank APK</text>
  <text class="sub" x="56" y="150">sends XOR+b64 "enc_data"</text>
  <text class="sub" x="56" y="166">JWT in Authorization header</text>

  <!-- network trust boundary -->
  <rect class="tb" x="300" y="48" width="580" height="360"/>
  <text class="tbl" x="312" y="66">Network (cleartext HTTP :3000)  +  Server trust boundary</text>

  <!-- API server -->
  <rect class="box" x="360" y="110" width="230" height="160" rx="8"/>
  <text class="lbl" x="376" y="134">Express API  /api/*</text>
  <text class="sub" x="376" y="154">user/login, register, profile</text>
  <text class="sub" x="376" y="170">balance/view, balance/transfer</text>
  <text class="sub" x="376" y="186">beneficiary/add, approve</text>
  <text class="sub" x="376" y="202">transactions/view, download</text>
  <text class="sub" x="376" y="222">validateUserToken: jwt.verify(</text>
  <text class="sub" x="376" y="238">  token, "secret")  &lt;- weak key</text>
  <text class="sub" x="376" y="254">crypt: XOR(key="amazing")+b64</text>

  <!-- DB -->
  <rect class="store" x="680" y="130" width="170" height="110" rx="8"/>
  <text class="lbl" x="696" y="156">Database</text>
  <text class="sub" x="696" y="176">users(balance,is_admin,</text>
  <text class="sub" x="696" y="192">  account_number,password)</text>
  <text class="sub" x="696" y="208">beneficiaries, transactions</text>

  <!-- flows -->
  <path class="flow" d="M240,135 L360,135"/>
  <text class="flowt" x="246" y="116">request: enc_data body</text>
  <text class="flowt" x="246" y="129">+ Bearer JWT</text>
  <path class="flow" d="M360,165 L240,165"/>
  <text class="flowt" x="246" y="184">response:</text>
  <text class="flowt" x="246" y="197">enc_data body</text>
  <path class="flow" d="M590,185 L680,185"/>
  <text class="flowt" x="596" y="178">Sequelize</text>

  <!-- flaws callouts -->
  <text class="flaw" x="312" y="300">Observed flaws (all confirmed against the running backend):</text>
  <text class="flaw" x="312" y="318">1. Cleartext transport — no TLS; traffic readable/modifiable on the wire.</text>
  <text class="flaw" x="312" y="334">2. XOR "encryption" (key "amazing") — reversible; provides no confidentiality.</text>
  <text class="flaw" x="312" y="350">3. JWT forgery — HS256 secret is "secret"; forge any user/admin token -> takeover.</text>
  <text class="flaw" x="312" y="366">4. Privilege escalation — forged admin-username token passes validateAdminToken.</text>
  <text class="flaw" x="312" y="382">5. Replay — authenticated transfer replays with no nonce/idempotency (double-spend).</text>
  <text class="flaw" x="312" y="398">(alg:none is rejected by jsonwebtoken ^8.5.1 — the open door is the weak secret.)</text>
</svg>'''

STRIDE = [
    ("stride_category", "channel_element", "threat", "observed_in_dvb", "evidence", "control_the_paper_recommends"),
    ("Spoofing", "JWT auth", "Forge a token to impersonate any user/admin (secret='secret')",
     "YES — takeover + privesc succeeded", "results/raw/exp2_t3_jwt_forgery, exp2_t5_admin_privesc",
     "Strong random server-side secret / asymmetric signing; pin algorithms"),
    ("Tampering", "Request body / transfer params", "Modify amount/to_account in transit (cleartext + reversible XOR)",
     "YES — bodies fully recoverable/modifiable", "results/raw/exp2_t2_weakcrypto",
     "TLS with real crypto; server-side authorization & input validation"),
    ("Repudiation", "Transfer endpoint", "Replay an authenticated transfer; no server-side nonce/audit to distinguish",
     "YES — 3 replays each re-debited", "results/raw/exp2_t6_replay/balances.json",
     "Idempotency keys / nonces; immutable audit log (paper's L4/L5 audit)"),
    ("Information disclosure", "Transport + payload", "Read credentials/balances via MITM on cleartext + reversible encoding",
     "YES — plaintext recovered from wire", "results/raw/exp2_t1_cleartext, exp2_t2_weakcrypto",
     "TLS + certificate pinning (L1-L3); never roll-your-own crypto"),
    ("Denial of service", "Unauthenticated endpoints", "Health/register reachable unauthenticated; no rate limiting observed",
     "PARTIAL — not the focus of Exp 2", "results/raw/exp2_t1_cleartext",
     "Rate limiting / WAF (out of scope here; noted honestly)"),
    ("Elevation of privilege", "Admin middleware", "Reach admin-only approve via forged admin-username token",
     "YES — approval succeeded", "results/raw/exp2_t5_admin_privesc",
     "Verify privilege from a trustworthy source, not a forgeable token claim"),
]


def main():
    os.makedirs(FIG, exist_ok=True)
    os.makedirs(TBL, exist_ok=True)
    with open(os.path.join(FIG, "exp2_dataflow.svg"), "w") as f:
        f.write(SVG)
    with open(os.path.join(TBL, "exp2_threatmodel.csv"), "w", newline="") as f:
        csv.writer(f).writerows(STRIDE)
    print("wrote", os.path.join(FIG, "exp2_dataflow.svg"))
    print("wrote", os.path.join(TBL, "exp2_threatmodel.csv"))


if __name__ == "__main__":
    main()
