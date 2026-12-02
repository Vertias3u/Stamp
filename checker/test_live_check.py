# SPDX-License-Identifier: Apache-2.0
"""Offline proof: injected issuer, no sockets, published test keys only."""
import base64
import copy
import hashlib
import io
import json
from pathlib import Path
import unittest
import sys

sys.dont_write_bytecode = True
from contextlib import redirect_stdout
from unittest.mock import patch

import ed25519
import stamp
import live_check as live

CORPUS = json.loads((Path(__file__).resolve().parents[1] / 'vectors/vectors.json').read_text())
VECTORS = [v for v in CORPUS['vectors'] if v['id'].startswith('check/')]
SEED = hashlib.sha256(CORPUS['seedStrings']['issuer'].encode()).digest()
AGENT = bytes(range(32))
ISSUER = 'https://issuer.example'
MID = '33333333-3333-4333-8333-333333333333'
NOW = 1795435200


def jws(claims, typ='passcontrol-agent+jwt'):
    header = {'alg': 'EdDSA', 'typ': typ, 'kid': VECTORS[0]['inputs']['issuerPublicKey']['kid']}
    message = stamp.b64u(stamp.canonical(header).encode()) + '.' + stamp.b64u(stamp.canonical(claims).encode())
    return message + '.' + stamp.b64u(ed25519.sign(SEED, message.encode()))


class LiveTests(unittest.TestCase):
    def test_all_recorded_answers(self):
        self.assertEqual(len(VECTORS), 21)
        for vector in VECTORS:
            with self.subTest(vector=vector['id']):
                i = vector['inputs']
                # Feed each recorded response through the actual injected check path.
                runner = live.Runner({'STAMP_ISSUER': ISSUER, 'STAMP_ALLOW_OTHER_ISSUER': '1',
                                      'STAMP_PASSPORT_SECRET': stamp.b64u(AGENT), 'STAMP_MANDATE_ID': MID},
                                     lambda *args: (200, {'cache-control': 'no-store'}, dict(copy.deepcopy(vector['expected']), apiVersion='v1', notPermission=stamp.NOTICE)),
                                     lambda _: None, lambda: NOW)
                runner.keys = [i['issuerPublicKey']]
                runner.check(i['body'], vector['expected'])

    def test_tampered_answers_fail_without_values(self):
        vector = next(v for v in VECTORS if v['id'] == 'check/per_act')
        for field in ('reason', 'receipt', 'remaining', 'cache-control', 'clause'):
            answer = copy.deepcopy(vector['expected'])
            headers = {'cache-control': 'no-store'}
            if field == 'cache-control':
                headers.clear()
            elif field == 'receipt':
                a, b, _ = answer[field].split('.')
                answer[field] = a + '.' + b + '.' + stamp.b64u(bytes(64))
            elif field == 'remaining':
                answer[field] = {'secret-key-name': 'DO-NOT-PRINT'}
            else:
                answer[field] = 'DO-NOT-PRINT'
            with self.subTest(field=field):
                with self.assertRaises(live.Failure) as raised:
                    live.verify_answer(200, headers, answer, vector['expected'], vector['inputs']['body'],
                                       [vector['inputs']['issuerPublicKey']], ISSUER)
                self.assertNotIn('DO-NOT-PRINT', str(raised.exception))
                self.assertNotIn('secret-key-name', str(raised.exception))

    def test_wrong_remaining_and_missing_receipt(self):
        v = VECTORS[0]
        for mutation in ('remaining', 'receipt', 'boolean'):
            answer = copy.deepcopy(v['expected'])
            if mutation == 'remaining':
                answer['remaining']['amount'] += 1
            elif mutation == 'boolean':
                answer['remaining']['amount'] = True
            else:
                del answer['receipt']
            with self.assertRaises(live.Failure):
                live.verify_answer(200, {'cache-control': 'no-store'}, answer, v['expected'],
                                   v['inputs']['body'], [v['inputs']['issuerPublicKey']], ISSUER)

    def test_request_signature_and_mint_proof(self):
        passport = stamp.b64u(ed25519.public_key(AGENT))
        request = live.signed_request(ISSUER, AGENT, passport, jws({'mnd': {'id': MID}}), MID, 'buy',
                                      {'value': 1, 'currency': 'EUR'}, False, NOW)
        headers = request['headers']
        directory = ISSUER + '/agents/' + passport + '/keys'
        key = {'kty': 'OKP', 'crv': 'Ed25519', 'x': passport}
        key['kid'] = stamp.thumbprint(key)
        proof = stamp.verify_request({'request': request, 'now': NOW,
                                      'trustedIssuer': ISSUER, 'verifierOptions': {}},
                                     stamp.Transport([{'url': directory, 'body': {'keys': [key]},
                                                       'mediaType': 'application/http-message-signatures-directory+json'}]))
        self.assertTrue(proof['ok'])
        self.assertIn('passcontrol-act', headers)

    def test_injected_end_to_end_and_rate_limit(self):
        env = {'STAMP_ISSUER': ISSUER, 'STAMP_ALLOW_OTHER_ISSUER': '1',
               'STAMP_PASSPORT_SECRET': stamp.b64u(AGENT), 'STAMP_MANDATE_ID': MID}
        for tamper in (None, 'reason', 'remaining', 'receipt', 'cache-control', '429'):
            fake = FakeIssuer(tamper)
            output = io.StringIO()
            with redirect_stdout(output):
                result = live.run(env, transport=fake, sleep=lambda _: None, clock=lambda: NOW)
            self.assertEqual(fake.jwks_reads, 1)
            self.assertEqual(result, 0 if tamper in (None, '429') else 1, output.getvalue())
            self.assertIn('SUMMARY', output.getvalue())
            if tamper is None:
                self.assertIn('SUMMARY PASS=12 FAIL=0 NOT RUN=9 TOTAL=21', output.getvalue())
            elif tamper != '429':
                field = {'reason': 'reason', 'remaining': 'remaining',
                         'receipt': 'receipt.signature', 'cache-control': 'cache-control'}[tamper]
                self.assertTrue(any(line.startswith('FAIL ') and field + ':' in line
                                    for line in output.getvalue().splitlines()), output.getvalue())
            if tamper == 'remaining':
                self.assertIn('NOT RUN check/total needs both commits', output.getvalue())
                self.assertIn('NOT RUN check/count needs both commits', output.getvalue())
            self.assertEqual(sum(line.startswith(('PASS ', 'FAIL ', 'NOT RUN ')) for line in output.getvalue().splitlines()), 21)
            for secret in (env['STAMP_PASSPORT_SECRET'], fake.token, 'DO-NOT-PRINT'):
                self.assertNotIn(secret, output.getvalue())


    def test_signed_receipt_claim_tampering(self):
        v = VECTORS[0]
        for field in ('signature_hash', 'amount', 'clause', 'claimed', 'where', 'current'):
            answer = copy.deepcopy(v['expected'])
            c = stamp.compact(answer['receipt'])[1]
            c['door'][field] = 'DO-NOT-PRINT'
            answer['receipt'] = jws(c, 'passcontrol-receipt+jwt')
            with self.subTest(field=field), self.assertRaises(live.Failure):
                live.verify_answer(200, {'cache-control': 'no-store'}, answer, v['expected'],
                                   v['inputs']['body'], [v['inputs']['issuerPublicKey']], ISSUER)

    def test_live_run_2_shapes_explain_themselves(self):
        # Live 2026-12-02 run 2: a mandate that was not fresh and an error answer
        # read as 'unexpected field'. Each now says what is wrong.
        env = {'STAMP_ISSUER': ISSUER, 'STAMP_ALLOW_OTHER_ISSUER': '1',
               'STAMP_PASSPORT_SECRET': stamp.b64u(AGENT), 'STAMP_MANDATE_ID': MID}
        cases = {'revoked-view': 'NOT RUN check/inside mandate is revoked, not active',
                 'wrong-clause': 'NOT RUN check/inside mandate clause differs from the runbook test clause',
                 '503': 'FAIL check/per_act status: unexpected HTTP 503',
                 'used': 'NOT RUN check/inside peek showed a used mandate',
                 'per-act-inside': 'FAIL check/per_act answer.remaining: unexpected field'}
        for tamper, line in cases.items():
            output = io.StringIO()
            with redirect_stdout(output):
                live.run(env, transport=FakeIssuer(tamper), sleep=lambda _: None, clock=lambda: NOW)
            with self.subTest(tamper=tamper):
                self.assertIn(line, output.getvalue())
                if tamper == 'used':
                    self.assertIn('create a fresh one', output.getvalue())

    def test_receipt_check_start_may_precede_signing(self):
        # Live 2026-12-02: door.at is when the check began, iat when the receipt was
        # signed; a database write that crosses a second boundary makes them differ.
        v = VECTORS[0]
        base = stamp.compact(v['expected']['receipt'])[1]

        def verify(at, iat, t0=None):
            answer = copy.deepcopy(v['expected'])
            c = copy.deepcopy(base)
            c['door']['at'], c['iat'] = at, iat
            c['t0'] = at * 1000 if t0 is None else t0
            answer['receipt'] = jws(c, 'passcontrol-receipt+jwt')
            live.verify_answer(200, {'cache-control': 'no-store'}, answer, v['expected'],
                               v['inputs']['body'], [v['inputs']['issuerPublicKey']], ISSUER)

        at = base['door']['at']
        verify(at, at)
        verify(at, at + 1)
        verify(at, at + 60)
        for bad in ((at, at - 1, None), (at, at + 61, None), (at, at + 1, (at + 1) * 1000), ('x', at, 0)):
            with self.subTest(bad=bad), self.assertRaises(live.Failure):
                verify(*bad)

    def test_stop_adapter_restores_after_failure_or_uncertain_write(self):
        from live_passcontrol_stop import stopped
        for failed_arm in (False, True):
            calls = []
            state = {'armed': False, 'platform_kill': False}
            class R:
                env = {'PC_CONTROL_KEY': 'DO-NOT-PRINT'}
                def call(self, method, path, body=None, headers=None):
                    calls.append((method, body))
                    if method == 'PUT':
                        state['armed'] = body['armed']
                        if body['armed'] and failed_arm:
                            raise live.Failure('transport: unavailable response')
                    return 200, {}, {'data': dict(state)}
            def failed_check():
                raise live.Failure('decision: unexpected string')
            with self.assertRaises(live.Failure):
                stopped(R(), failed_check)
            self.assertFalse(state['armed'])
            self.assertEqual(calls[-2:], [('PUT', {'armed': False}), ('GET', None)])

    def test_issuer_boundary_and_redirects(self):
        env = {'STAMP_ISSUER': 'https://passcontrol.vertias.eu.attacker.example',
               'STAMP_PASSPORT_SECRET': stamp.b64u(AGENT), 'STAMP_MANDATE_ID': MID}
        calls = []
        with redirect_stdout(io.StringIO()):
            self.assertEqual(live.run(env, transport=lambda *a: calls.append(a)), 1)
        self.assertEqual(calls, [])
        env['STAMP_ISSUER'] = 'https://preview.vercel.app'
        runner = live.Runner(env, lambda *a: (302, {}, {}), lambda _: None, lambda: NOW)
        with self.assertRaises(live.Failure):
            runner.call('GET', '/.well-known/jwks.json')
        with self.assertRaises(live.Failure):
            live.NoRedirect().redirect_request(None, None, 302, '', {}, 'https://attacker.example')

    def test_optional_owner_states(self):
        for name in ('trial', 'revoked', 'expired', 'mandate_changed', 'not_started'):
            fake = FakeIssuer(None)
            fake('POST', ISSUER + '/api/auth/agent-token', {}, {
                'payload': stamp.b64u(live.json_bytes({'purpose': 'agent-token'})),
                'signature': stamp.b64u(ed25519.sign(AGENT, live.json_bytes({'purpose': 'agent-token'})))})
            env = {'STAMP_ISSUER': ISSUER, 'STAMP_ALLOW_OTHER_ISSUER': '1',
                   'STAMP_PASSPORT_SECRET': stamp.b64u(AGENT), 'STAMP_SCENARIO': name,
                   'STAMP_' + name.upper() + '_MANDATE_ID': MID,
                   'STAMP_' + name.upper() + '_TOKEN': fake.token}
            v = next(v for v in VECTORS if v['id'] == 'check/' + name)
            answer = copy.deepcopy(v['expected'])
            answer.pop('receipt', None)
            if name == 'mandate_changed':
                answer['narrowed_since'] = 'a' * 64
            def transport(method, url, headers, body):
                if url.endswith('/check'):
                    return 200, {'cache-control': 'no-store'}, dict(answer, apiVersion='v1', notPermission=stamp.NOTICE)
                return fake(method, url, headers, body)
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(live.run(env, transport, lambda _: None, lambda: NOW), 0)
            self.assertIn('PASS check/' + name + ' verified', output.getvalue())

    def test_no_network_without_configuration(self):
        with patch('urllib.request.OpenerDirector.open', side_effect=AssertionError('network')):
            with redirect_stdout(io.StringIO()):
                self.assertEqual(live.run({}), 0)


class FakeIssuer:
    """HTTP-shaped function; queue expectations independent of the checker evaluator."""
    def __init__(self, tamper):
        self.tamper = tamper
        self.jwks_reads = 0
        self.token = ''
        self.calls = 0
        self.receipts = {}
        self.amount = 0
        self.count = 0
        self.peek_seen = set()
        if tamper == 'used':
            self.amount, self.count = 1, 1

    def __call__(self, method, url, headers, body):
        if url.endswith('/api/public/v1/mandates/' + MID):
            clause = live.FRESH_CLAUSE + ' until Thu 3 Dec 2026, 13:49:52 UTC.'
            if self.tamper == 'wrong-clause':
                clause = clause.replace('0.01 EUR per act', '1.00 EUR per act')
            state = 'revoked' if self.tamper == 'revoked-view' else 'active'
            return 200, {}, {'data': {'sentences': [clause], 'status': state}}
        if url.endswith('/.well-known/jwks.json'):
            self.jwks_reads += 1
            return 200, {}, {'keys': [VECTORS[0]['inputs']['issuerPublicKey']]}
        if url.endswith('/api/auth/agent-token'):
            payload = stamp.unb64u(body['payload'])
            claims = json.loads(payload)
            assert ed25519.verify(ed25519.public_key(AGENT), payload, stamp.unb64u(body['signature']))
            assert claims['purpose'] == 'agent-token'
            self.token = jws({'iss': ISSUER, 'sub': stamp.b64u(ed25519.public_key(AGENT)),
                              'agid': 'agent', 'aud': 'https://shop.example', 'iat': NOW,
                              'exp': NOW + 900, 'ver': 1, 'jti': 'token-id',
                              'mnd': {'id': MID, 'hash': 'a' * 64}})
            return 200, {}, {'token': self.token}
        self.calls += 1
        h = {'cache-control': 'no-store'}
        if self.tamper == '429':
            return 429, h, {'error': {'code': 'rate_limited'}}
        if 'request' not in body or ('amount' in body and 'currency' not in body['amount']):
            return 400, h, {'error': {'code': 'invalid_request'}, 'apiVersion': 'v1', 'notPermission': stamp.NOTICE}
        r = body['request']
        sig = r['headers']['signature']
        # The fake is deliberately not the production evaluator; select recorded
        # expectation templates by the request mutations and independent tiny ledger.
        scenario = 'peek'
        if sig in self.receipts:
            return 200, h, copy.deepcopy(self.receipts[sig])
        if sig.startswith('pc=:AAAA') or not url.endswith('/' + MID + '/check'):
            scenario = 'invalid_proof'
        else:
            intent = json.loads(stamp.unb64u(r['headers']['passcontrol-act']))
            if intent['commit'] != body['commit']:
                scenario = 'unsigned_intent'
            elif body['act'] == 'sign_up':
                scenario = 'clause'
            elif body.get('amount', {}).get('currency') == 'USD':
                scenario = 'currency'
            elif body.get('amount', {}).get('value', 0) > 1:
                scenario = 'per_act'
            elif body['act'] == 'buy' and self.amount + body.get('amount', {}).get('value', 0) > 2:
                scenario = 'total'
            elif body['act'] == 'buy' and self.count >= 2:
                scenario = 'count'
            elif sig in self.peek_seen:
                scenario = 'replay'
            elif body['commit']:
                scenario = 'inside'
        template = copy.deepcopy(next(v['expected'] for v in VECTORS if v['id'] == 'check/' + scenario))
        if scenario in ('inside', 'peek'):
            if body['act'] == 'buy':
                if body['commit']:
                    self.amount += body['amount']['value']; self.count += 1
                template['remaining'] = {'amount': 2 - self.amount, 'currency': 'EUR', 'count': 2 - self.count}
            template['clause'] = 0
            if not body['commit']:
                self.peek_seen.add(sig)
        if scenario == 'count':
            template['clause'] = 0
        template.update(apiVersion='v1', notPermission=stamp.NOTICE)
        if 'receipt' in template:
            if scenario == 'inside' and sig in self.receipts:
                return 200, h, self.receipts[sig]
            c = stamp.compact(template['receipt'])[1]
            c.update(iss=ISSUER, sub=stamp.b64u(ed25519.public_key(AGENT)), agid='agent')
            c['msn']['id'] = MID
            c['door'].update(act=body['act'], clause=template['clause'],
                             signature_hash=stamp.digest(sig), claimed='a' * 64, current='a' * 64)
            c['mth'] = body['act'].upper()
            if 'amount' in body:
                c['door']['amount'] = body['amount']
            else:
                c['door'].pop('amount', None)
            template['receipt'] = jws(c, 'passcontrol-receipt+jwt')
            if scenario == 'inside':
                self.receipts[sig] = copy.deepcopy(template)
        if self.tamper == 'reason' and 'reason' in template:
            template['reason'] = 'DO-NOT-PRINT'
        if self.tamper == 'remaining' and 'remaining' in template:
            template['remaining'] = {'count': 999}
        if self.tamper == 'receipt' and 'receipt' in template:
            a, b, _ = template['receipt'].split('.')
            template['receipt'] = a + '.' + b + '.' + stamp.b64u(bytes(64))
        if self.tamper == 'cache-control':
            h.clear()
        if self.tamper == 'per-act-inside' and body.get('amount', {}).get('value') == 2:
            return 200, h, {'decision': 'inside', 'kind': 'special', 'clause': 0, 'remaining': {'count': 2},
                            'apiVersion': 'v1', 'notPermission': stamp.NOTICE}
        if self.tamper == '503' and body.get('amount', {}).get('value') == 2:
            return 503, h, {'error': {'code': 'verification_unavailable'}, 'apiVersion': 'v1', 'notPermission': stamp.NOTICE}
        return 200, h, template


if __name__ == '__main__':
    unittest.main()
