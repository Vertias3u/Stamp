# SPDX-License-Identifier: Apache-2.0
"""One-receipt checks against published vectors; no network connections."""
import contextlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from urllib.request import Request

sys.dont_write_bytecode = True
import stamp
import verify_receipt as checker

CORPUS = json.loads((Path(__file__).resolve().parents[1] / 'vectors/vectors.json').read_text())
VECTOR = next(v for v in CORPUS['vectors'] if v['id'] == 'check/inside')
TOKEN = VECTOR['expected']['receipt']
KEYS = {'keys': [VECTOR['inputs']['issuerPublicKey']]}


def changed(part, field, value):
    pieces = TOKEN.split('.')
    obj = json.loads(stamp.unb64u(pieces[part]))
    obj[field] = value
    pieces[part] = stamp.b64u(json.dumps(obj, separators=(',', ':')).encode())
    return '.'.join(pieces)


class ReceiptTests(unittest.TestCase):
    def run_cli(self, token=TOKEN, extra=(), offline=True):
        with tempfile.TemporaryDirectory() as folder:
            keys = Path(folder) / 'keys.json'
            keys.write_text(json.dumps(KEYS))
            args = ['-'] + (['--jwks', str(keys)] if offline else []) + list(extra)
            output = io.StringIO()
            with patch('sys.stdin', io.StringIO(' \n' + token + '\n')), contextlib.redirect_stdout(output):
                status = checker.main(args)
            return status, output.getvalue()

    def test_valid_offline_and_stdin(self):
        status, output = self.run_cli()
        self.assertEqual(status, 0)
        self.assertIn('VALID', output)
        self.assertIn('verdict: \"counted\"', output)
        self.assertIn('2026-11-23T12:00:00Z', output)
        self.assertIn('door.act: "buy"', output)

    def test_payload_byte(self):
        status, output = self.run_cli(changed(1, 'iat', 1795435201))
        self.assertEqual(status, 1)
        self.assertIn('signature', output)
        self.assertNotIn('issuer.example', output)

    def test_wrong_typ(self):
        status, output = self.run_cli(changed(0, 'typ', 'wrong'))
        self.assertEqual(status, 1)
        self.assertIn('header.typ', output)

    def test_wrong_alg(self):
        status, output = self.run_cli(changed(0, 'alg', 'HS256'))
        self.assertEqual(status, 1)
        self.assertIn('header.alg', output)

    def test_unknown_kid(self):
        status, output = self.run_cli(changed(0, 'kid', 'missing'))
        self.assertEqual(status, 1)
        self.assertIn('header.kid', output)

    def test_unallowlisted_issuer_before_fetch(self):
        with patch.object(checker, 'fetch_jwks') as fetch:
            status, output = self.run_cli(offline=False)
        self.assertEqual(status, 1)
        self.assertIn('issuer', output)
        fetch.assert_not_called()

    def test_any_vercel_app_issuer_needs_explicit_pin(self):
        # The receipt names its own issuer: a self-chosen *.vercel.app host must not be trusted by default.
        for iss in ('https://evil.vercel.app', 'https://passcontrol-preview.vercel.app'):
            with patch.object(checker, 'fetch_jwks') as fetch:
                status, output = self.run_cli(changed(1, 'iss', iss), offline=False)
            self.assertEqual(status, 1, iss)
            self.assertIn('issuer', output)
            fetch.assert_not_called()

    def test_explicit_issuer_and_mismatch(self):
        with patch.object(checker, 'fetch_jwks', return_value=KEYS) as fetch:
            self.assertEqual(self.run_cli(extra=['--issuer', 'https://issuer.example'], offline=False)[0], 0)
            fetch.assert_called_once_with('https://issuer.example')
        with patch.object(checker, 'fetch_jwks') as fetch:
            self.assertEqual(self.run_cli(extra=['--issuer', 'https://other.example'])[0], 1)
            fetch.assert_not_called()

    def test_redirect_refused(self):
        with self.assertRaises(checker.NetworkError):
            checker.NoRedirect().redirect_request(Request('https://issuer.example'), None, 302, '', {}, 'https://other.example')
        with patch.object(checker, 'build_opener') as build:
            build.return_value.open.side_effect = checker.NetworkError('transport.redirect: unexpected response')
            status, output = self.run_cli(extra=['--issuer', 'https://issuer.example'], offline=False)
        self.assertEqual(status, 2)
        self.assertIn('transport.redirect', output)
        self.assertEqual(build.return_value.open.call_args.kwargs['timeout'], 10)

    def test_https_required_even_explicit(self):
        with patch.object(checker, 'fetch_jwks') as fetch:
            self.assertEqual(self.run_cli(changed(1, 'iss', 'http://issuer.example'), extra=['--issuer', 'http://issuer.example'], offline=False)[0], 1)
            fetch.assert_not_called()


if __name__ == '__main__':
    unittest.main()
