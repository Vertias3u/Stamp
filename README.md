# Stamp v1

Stamp is how a website (a door) checks an AI agent: who it is, whether its owner's mandate allows this act, and a signed record that the act happened. It profiles existing HTTP Message Signatures, Web Bot Auth and AP2-framework mandate issuance; it introduces no cryptography. PassControl is the reference implementation.

- [SPEC.md](SPEC.md): the Stamp v1 specification.
- [vectors/vectors.json](vectors/vectors.json): deterministic conformance vectors.
- [vectors/currencies.json](vectors/currencies.json): the pinned currency set.
- [checker/](checker/): an independent Python checker with no product imports or network requests. See its [README](checker/README.md) for scope and limitations.

Run from this repository's root with Python 3.9+ (standard library; optional cryptography):

```sh
python3 checker/run_vectors.py
python3 checker/test_checker.py
STAMP_PURE_PYTHON=1 python3 checker/run_vectors.py
```

Status: 48 offline vectors PASS in the independent checker. The 21 check/* vectors need a live server and were not run by it. These results are scoped to this corpus and do not establish complete interoperability or production readiness. The included pure-Python cryptography is test tooling, not constant-time production key handling.

Stamp v1 by Vertias.

The specification and vectors are licensed under [CC BY 4.0](LICENSE); the Python checker is licensed under [Apache-2.0](checker/LICENSE). Copyright Vertias.
