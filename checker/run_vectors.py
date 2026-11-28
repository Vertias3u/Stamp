#!/usr/bin/env python3
"""Run every published vector; nonzero exit status means at least one FAIL."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

sys.dont_write_bytecode = True
import ed25519
from stamp import b64u, evaluate


def difference(actual, expected, path='$'):
    if type(actual) is not type(expected):
        return f'{path}: type {type(actual).__name__}, expected {type(expected).__name__}'
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            return f'{path}: keys {sorted(actual)}, expected {sorted(expected)}'
        for k in expected:
            result = difference(actual[k], expected[k], path + '.' + k)
            if result:
                return result
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            return f'{path}: length {len(actual)}, expected {len(expected)}'
        for n, (a, e) in enumerate(zip(actual, expected)):
            result = difference(a, e, f'{path}[{n}]')
            if result:
                return result
    elif actual != expected:
        return f'{path}: got {str(actual)[:100]!r}, expected {str(expected)[:100]!r}'
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--vectors', type=Path, default=Path(__file__).resolve().parents[1] / 'vectors/vectors.json')
    args = parser.parse_args()
    corpus = json.loads(args.vectors.read_text(encoding='utf-8'))
    seeds = {k: hashlib.sha256(v.encode()).digest() for k, v in corpus['seedStrings'].items()}
    counts = {'PASS': 0, 'FAIL': 0, 'NOT RUN': 0}
    print('Ed25519 backend:', ed25519.BACKEND)
    for vector in corpus['vectors']:
        i = vector['inputs']
        if i['path'] == 'check':
            state, reason = 'NOT RUN', 'live mandate check requires PassControl server, durable counters and stop state; offline fixture is not live evidence'
        else:
            try:
                for kind in ('agent', 'issuer'):
                    assert b64u(ed25519.public_key(seeds[kind])) == i[kind + 'PublicKey']['x'], kind + ' seed/public key mismatch'
                actual = evaluate(i, seeds['issuer'])
                mismatch = difference(actual, vector['expected'])
                if mismatch:
                    state, reason = 'FAIL', mismatch
                else:
                    state = 'PASS'
                    reason = actual.get('reason') or actual.get('body', {}).get('error', {}).get('code') or 'exact result and cryptographic bytes match'
                    if i['path'] == 'credential' and 'credential' in i:
                        reason = 'signature and generic decode match; unknown constraint rejected by door policy (reference evaluator not implemented)'
            except Exception as error:
                state, reason = 'FAIL', type(error).__name__ + ': ' + str(error)
        counts[state] += 1
        print(f'{state} {vector["id"]}: {reason}')
    print(f'TOTAL PASS={counts["PASS"]} FAIL={counts["FAIL"]} NOT RUN={counts["NOT RUN"]} TOTAL={sum(counts.values())}')
    return int(counts['FAIL'] != 0)


if __name__ == '__main__':
    sys.exit(main())
