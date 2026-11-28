# Independent Stamp Python checker

Run from the repository root (or pass `--vectors /path/to/vectors.json`):

```sh
python3 checker/run_vectors.py
python3 checker/test_checker.py
STAMP_PURE_PYTHON=1 python3 checker/run_vectors.py
```

Python 3.9+; standard library plus optional `cryptography`. If installed,
`cryptography` supplies Ed25519 signing/verification with strict validation;
otherwise the included pure-Python implementation follows
[RFC 8032, section 5.1](https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1).
The current environment has no `cryptography`, so verification used the fallback.
`STAMP_PURE_PYTHON=1` forces that backend. It is test tooling, not constant-time
production key handling. Only published test seed strings are used; no seed/key
material is written to disk. Tests include an RFC known answer and rejection of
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

All `check/*` live mandate vectors are NOT RUN because no live PassControl server,
durable counters, storage or stop state is provided. Supplied helper answers are
transport fixtures, not proof of a live check. Receipts inside those unrun cases
are not claimed as verified. No network requests are made.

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
