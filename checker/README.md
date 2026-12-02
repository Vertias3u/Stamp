# Independent Stamp Python checker

Run from the repository root (or pass `--vectors /path/to/vectors.json`):

```sh
python3 checker/run_vectors.py
python3 checker/test_checker.py
python3 checker/test_live_check.py
STAMP_PURE_PYTHON=1 python3 checker/run_vectors.py
```

Python 3.9+; standard library plus optional `cryptography`. If installed,
`cryptography` supplies Ed25519 signing/verification with strict validation;
otherwise the included pure-Python implementation follows
[RFC 8032, section 5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1).
The current environment has no `cryptography`, so verification used the fallback.
`STAMP_PURE_PYTHON=1` forces that backend. It is test tooling, not constant-time
production key handling. Offline tests use reproducible public test seeds; live
seeds come from environment input. No seed/key material is written to disk. Tests include an RFC known answer and rejection of
message/signature/URL/intent/payload tampering, noncanonical encodings and unsafe
integers.

Every vector receives PASS, FAIL or NOT RUN with a reason, followed by totals.
Exit status is 1 if any FAIL occurs, 0 otherwise. Current corpus: **48 PASS,
0 FAIL, 21 NOT RUN (69 total)**. Exact result dictionaries and signature-base
text/hex are compared, not just success booleans. The evaluator never receives
expected results; only the runner compares them.

Coverage: structured HTTP signatures and directory fixtures; token JWS,
audience/claims/time/trust and signed revocation-list fixtures; offline SDK helper
responses; lookup and route error branches; deterministic credential issuance,
public/private hashes and signature verification. The credential is regenerated
from the document and runtime-derived test seed and compared byte for byte.

The offline vector command leaves all 21 `check/*` vectors NOT RUN. The opt-in
`live_check.py` maps all 21 to live steps or an explicit reason for NOT RUN.
Live records: see [results/](../results/) for dated owner-submitted results and
their coverage limits. Supplied helper answers and offline fake-issuer tests do not prove a live check. The
offline commands make no network requests.

The unknown-constraint vector checks generic decoding and the reference's stated
lack of evaluation; a separate policy guard rejects unknown constraints. Its PASS
does not claim complete AP2 constraint conformance. The checker is scoped to this
corpus, not a production verifier: URL handling supports the canonical ASCII
fixture subset, transport is simulated,
and mission/live currency validation supports EUR/USD rather than the full host
runtime registry. Mission parsing now validates the specified private/public
grammar before normalization and commitment. SDK amount preflight uses the
specified syntax-only currency check. Resolved rules and remaining decisions are
described in the specification and the limitations above.

The initial clean-room phase used only the spec, vectors and RFC 8032. During the
subsequent reconciliation, reference code and tests were read to make the spec
self-contained; the checker still imports no product code and never reads an
expected result while evaluating. Supported versions, private projection,
credential byte order/id, fixture adapters, metadata and legacy status schema now
come from explicit spec sections. Currency portability and the missing product
constraint evaluator remain open. See [SPEC.md](../SPEC.md) for the protocol and [LICENSE](LICENSE) for the checker licence.


## Check one receipt

Save the compact JWS as receipt.txt, then run:

```sh
python3 checker/verify_receipt.py receipt.txt
# Offline, with keys saved from the issuer's JWKS:
python3 checker/verify_receipt.py --jwks keys.json receipt.txt
```

Use `-` instead of the filename for stdin. Online mode fetches the receipt's
canonical HTTPS issuer's `/.well-known/jwks.json`, with redirects refused,
a 10-second timeout and a 64 KiB response limit. Only the Cloud issuer
(`https://passcontrol.vertias.eu`) is trusted by default, because the receipt
names its own issuer; `--issuer URL` pins the exact issuer and explicitly
permits another HTTPS origin, such as your own self-hosted instance. It must match `iss` even offline.
Offline `--jwks` trusts the supplied keys as belonging to `iss`; a JWKS file
alone carries no origin metadata. Obtain it from an origin you trust.

VALID means the signature matches the issuer key. It does not establish that
the issuer was honest about what happened or that the key was not rotated
maliciously. It does not re-run the mandate check. Main signed claims are
printed only after verification. Failures report fixed fields and types.
Exit codes: 0 valid, 1 invalid, 2 usage or network/file error.

## Opt-in live mode

Run `python3 checker/live_check.py` only when authorized to contact the
issuer and consume disposable mandate caps. With no configuration it reports
21 NOT RUN and makes no requests. It imports only this checker and Python's
standard library (with the same optional cryptography backend as ed25519.py).

Use a fresh passport mandate every run: the runner commits **two EUR 0.01 acts**,
with no payment or shop contact. In the dashboard's “Give this agent a mandate”
form set duration 24 hours, website `https://shop.example`, act Buy, At most
(times) `2`, Per act `0.01`, In total `0.02`, currency EUR, and leave Until date
and UTC time at the generated 24-hour end. Use exactly one clause, review and
approve with the owner's passkey. The passport stays active and independently
owned. A Direct Agent Key is insufficient. Neither the issuer nor checker sends
a request to shop.example; it is the signed target and audience only.

Paste each command separately in zsh; secret input is hidden, never put in an
argument or shell history. Run from this repository's root:

```sh
export STAMP_ISSUER=https://passcontrol.vertias.eu
read -rs "STAMP_PASSPORT_SECRET?Passport private seed (base64url): " && export STAMP_PASSPORT_SECRET
read -r "STAMP_MANDATE_ID?Fresh mandate UUID: " && export STAMP_MANDATE_ID
python3 checker/live_check.py
unset STAMP_PASSPORT_SECRET STAMP_MANDATE_ID STAMP_ISSUER
```

Only canonical HTTPS issuer origins are accepted. The default issuer and
`*.vercel.app` are allowlisted; other origins require `STAMP_ALLOW_OTHER_ISSUER=1`.
Requests reject redirects, use a 10-second socket timeout and a 64 KiB response
cap, bypass environment proxies, and are paced at least five seconds apart
(including minting and control calls). HTTP 429 yields NOT RUN. Never interpret
exit code zero alone as full coverage: inspect every line and the SUMMARY.

The core independently signs the mint proof, HTTP signature and PassControl-Act,
verifies the minted token and every returned receipt against a single fetched
JWKS, checks receipt identity/intent/request digest/mission binding, checks exact
remaining caps after each commit and on saved replay, and requires no-store.
The issuer's HTTPS published keys are the trust anchor. This is not a proof of
SQL atomicity under concurrent writers or completed payment. All failure details
use fixed contract field names and types, never response values or unknown keys.

`shape` and `amount_without_currency` expect public-route HTTP 400
`invalid_request`, rather than the direct evaluator's recorded `shape` answer.
The peek is resent exactly to test `replay`; counted replay is checked separately
and must return the original receipt and original remaining caps even after the
second commit. The count refusal uses EUR 0.00 after both caps reach zero, so it
passes total arithmetic and reaches count. Per-act uses EUR 0.02 before commits.

Owner states: `STAMP_TRIAL_MANDATE_ID`, `STAMP_REVOKED_MANDATE_ID`,
`STAMP_EXPIRED_MANDATE_ID`, `STAMP_NOT_STARTED_MANDATE_ID`, and
`STAMP_MANDATE_CHANGED_MANDATE_ID` select optional prepared mandates. Supply the
corresponding `STAMP_<SCENARIO>_TOKEN` through hidden environment input if a pass
was minted before a transition. The token must still be valid, for this passport
and shop.example, with that exact mandate id. An id alone cannot make a revoked,
expired or future mandate mintable. Trial can mint directly while active.

For an owner-assisted single case, set `STAMP_SCENARIO` to `revoked`, `expired`,
`mandate_changed`, or `trial` and provide its mandate id and passport seed. The
runner mints before prompting for revocation, clause expiry or narrowing; the
pass never leaves memory. Complete the transition within 900 seconds, then press
Enter. Every other case reports NOT RUN. For expired, use a clause Until about
five minutes ahead while the mission duration remains 24 hours. For changed,
narrow Per act from 0.01 to 0.00 after minting. Revocation means the mandate, not
the agent or passport. For trial, use an owner-prepared active Shadow mission
with a public clause; the quick mandate form fixes Enforce and cannot create it.
The public quick form also starts immediately, so it cannot prepare not_started.
A pre-start token would need issuer support; this runner does not forge one.

`not_found` sends a random UUID and verifies `invalid_proof`, then reports NOT RUN
for the unreachable lookup branch: an issuer-signed pass must name an absent
mandate to reach it. `invalid_passport` is NOT RUN: a retired/unowned key usually
fails proof first, and a valid proof with subsequently mismatched live ownership
cannot be prepared safely through this public form. `cannot_count` is always
NOT RUN: no storage/counter faults are injected into a live service.

Optional PassControl stop adapter: on a disposable tenant, set
`STAMP_PASSCONTROL_STOP=1` and read `PC_CONTROL_KEY` using hidden input. It requires
a write-scope control key, verifies the initial tenant and platform switches are
off, arms the tenant switch after minting, checks stopped, and always attempts
to disarm in finally, then reads it back off. A transport outage can prevent
restoration: a FAIL requires the owner to check the dashboard switch immediately.
Unset `PC_CONTROL_KEY` and `STAMP_PASSCONTROL_STOP` after use. This adapter is
product-specific and separate from the Stamp core.

Offline `test_live_check.py` injects transport functions, never a localhost
server. It verifies all 21 recorded answers and the two-commit runner sequence,
and requires tampered reason, signature, remaining and cache headers to fail.
