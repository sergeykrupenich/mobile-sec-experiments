# Experiment 2 — network/API security results

Run against the **real** Damn Vulnerable Bank backend (`BackendServer`, Node/Express,
run locally on SQLite — a storage-engine swap only; the vulnerable app logic, the JWT
middleware, the XOR crypt and all routes are unchanged). Every test drives the actual
endpoints; the exact request/response bytes are archived under `results/raw/exp2_*`.
Harness: `tools/exp2_lib.py`, `tools/exp2_network.py`. Table: `results/tables/exp2_network.csv`.

## Results (before/after = baseline vs l1l3)

| Test | Outcome | What really happened (evidence) |
|---|---|---|
| cleartext_transport | **succeeded** | Backend serves plain HTTP on :3000, client uses `http://`. No TLS to pin. |
| weak_payload_crypto | **succeeded** | Bodies are `XOR(key="amazing")+base64`; recovered full plaintext JSON from a captured response. |
| jwt_forgery_takeover | **succeeded** | JWT is HS256 over `{username,is_admin}` signed with the literal secret `"secret"`. A forged token for `alice_exp2` (no password) returned her real account `771717…` / balance — full takeover. |
| jwt_alg_none | **blocked** | Unsigned `alg:none` token → `403 "jwt signature is required"`. jsonwebtoken ^8.5.1 rejects it; the open door is the weak secret (above), not alg confusion. |
| admin_privilege_escalation | **succeeded** | Admin-only `beneficiary/approve` reached with a forged token for the admin username; the pending beneficiary was approved. |
| replay_transfer | **succeeded** | One authenticated transfer (100) replayed 3×; Bob 10000→10100→10400, Alice 10000→9900→9600. No nonce/idempotency → double-spend. |

**5 of 6 attacks succeed against the live backend; `alg:none` is correctly rejected
(kept as an honest negative).**

### Variant note (baseline vs l1l3)

Every flaw here is **server/API-side**. The RASP build flavors (baseline, l1l3) are
**client-side** (root/emulator/Frida/pinning detection — see Exp 3). They do **not**
change backend behaviour, so each row is identical for both variants. That is itself a
finding worth stating in the paper: **client-side RASP does not mitigate server-side API
vulnerabilities** — the JWT-secret, transport, and replay issues must be fixed on the server.

## Paper artifacts (built from observed behaviour)

- `results/figures/exp2_dataflow.svg` — client → API → DB data-flow with trust
  boundaries and the five confirmed flaws annotated on the real endpoints.
- `results/tables/exp2_threatmodel.csv` — STRIDE table for this channel, each row tied
  to the raw evidence directory that demonstrates it.

## Reproduce

```bash
cd apps/Damn-Vulnerable-Bank/BackendServer && PORT=3000 node ./bin/www &   # SQLite backend
python3 tools/exp2_network.py          # 6 tests + raw evidence + exp2_network.csv
python3 tools/make_exp2_artifacts.py   # dataflow.svg + STRIDE table
```

## Limitations / honesty

- Backend runs on **SQLite** instead of MySQL (no DB server/Docker needed here). Only the
  storage engine differs; the vulnerable code paths exercised are the upstream ones. The
  swap is recorded in `config/config.json` (original kept as `config.json.orig`) and in
  `results/stand_config.md`.
- The end-to-end **MITM-with-the-APK** capture is **done** (Exp 2 Phase C): the baseline
  RASP flavor (built in Exp 3) runs on the emulator; its traffic was routed through
  mitmproxy, the real health-check request/response captured in cleartext, and the
  response `enc_data` decrypted to `{"message":"Success"}…` with the hardcoded XOR key.
  Evidence: `results/raw/exp2_mitm/decrypted_capture.txt`, `flows2.mitm`, `mitm_console2.log`.
  (The shipped l1l3/l1l5 flavors detect the rooted emulator / Frida and `finish()`, which
  is why the defenseless baseline flavor was used for the live capture.)
