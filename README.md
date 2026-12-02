# Stamp v1

Stamp is how a website (a door) checks an AI agent: who it is, whether its owner's mandate allows this act, and a signed record that the act happened. It profiles existing HTTP Message Signatures, Web Bot Auth and AP2-framework mandate issuance; it introduces no cryptography. PassControl is the reference implementation.

- [SPEC.md](SPEC.md): the Stamp v1 specification.
- [vectors/vectors.json](vectors/vectors.json): deterministic conformance vectors.
- [vectors/currencies.json](vectors/currencies.json): the pinned currency set.
- [checker/](checker/): an independent Python checker with no product imports, offline vectors and an opt-in HTTPS live mode. See its [README](checker/README.md) for scope and limitations.

## Results

Dated owner-submitted records are in [results/](results/). These are not certifications. Counts below describe each live run.

| Date | Issuer | Server version | PASS / FAIL / NOT RUN | Record |
|---|---|---|---|---|
| 2026-12-02 | https://passcontrol.vertias.eu | 2.0.1 | 12 / 0 / 9 | [Record](results/2026-12-02-cloud.md) |

## Run it yourself

Run these offline commands from this repository's root with Python 3.9+ (standard library; optional cryptography):

```sh
python3 checker/run_vectors.py
python3 checker/test_checker.py
python3 checker/test_live_check.py
STAMP_PURE_PYTHON=1 python3 checker/run_vectors.py
```

Check one receipt with `python3 checker/verify_receipt.py receipt.txt` (fetches issuer keys); see [scope and offline options](checker/README.md#check-one-receipt).

For opt-in live mode, fresh mandate setup and optional owner-state runs, follow the [checker README](checker/README.md#opt-in-live-mode).

Status: 48 offline vectors PASS in the independent checker. The 21 check/* scenarios have an opt-in live runner, with explicit NOT RUN results for unavailable owner state or unsafe fault injection. See [results/](results/) for dated live records and their coverage limits. These results are scoped to this corpus and do not establish complete interoperability or production readiness. The included pure-Python cryptography is test tooling, not constant-time production key handling.

Stamp v1 by Vertias.

The specification and vectors are licensed under [CC BY 4.0](LICENSE); the Python checker is licensed under [Apache-2.0](checker/LICENSE). Copyright Vertias.
