"""Independent negative checks, using only RFC data and the published vectors."""
import copy
import hashlib
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
import ed25519
from stamp import (Refusal, b64u, canonical, evaluate, issue_credential,
                   normalize_mission, operation, reject_unknown_constraints, unb64u)

CORPUS = json.loads((Path(__file__).resolve().parents[1] / 'vectors/vectors.json').read_text())
ISSUER_SEED = hashlib.sha256(CORPUS['seedStrings']['issuer'].encode()).digest()


def inputs(name):
    return copy.deepcopy(next(v['inputs'] for v in CORPUS['vectors'] if v['id'] == name))


class CheckerTests(unittest.TestCase):
    def test_rfc8032_known_answer(self):
        # RFC 8032 §7.1, TEST 1. Published test key only.
        seed = bytes.fromhex('9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60')
        public = bytes.fromhex('d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a')
        signature = bytes.fromhex('e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155'
                                  '5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b')
        self.assertEqual(ed25519.public_key(seed), public)
        self.assertEqual(ed25519.sign(seed, b''), signature)
        self.assertTrue(ed25519.verify(public, b'', signature))
        self.assertFalse(ed25519.verify(public, b'changed', signature))
        self.assertFalse(ed25519.verify(public, b'', signature[:32] + ed25519.L.to_bytes(32, 'little')))
        self.assertFalse(ed25519.eligible(bytes.fromhex('01' + '00' * 31)))
        self.assertFalse(ed25519.eligible((ed25519.P + 1).to_bytes(32, 'little')))

    def test_method_tamper(self):
        i = inputs('request/valid')
        i['request']['method'] = 'DELETE'
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'bad_signature'})

    def test_url_tamper(self):
        i = inputs('request/valid')
        i['request']['targetUri'] += '&changed=1'
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'bad_signature'})

    def test_signed_intent_tamper(self):
        i = inputs('request/valid')
        i['request']['headers']['passcontrol-act'] = b64u(b'{}')
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'bad_signature'})

    def test_expiry_precedes_transport_failure(self):
        i = inputs('request/valid')
        i['now'] += 300
        i['transportResponses'] = []
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'expired'})

    def test_wrong_audience_after_valid_signature(self):
        i = inputs('token/valid')
        i['verifierOptions']['audience'] += '/'
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'wrong_audience'})

    def test_payload_tamper(self):
        i = inputs('token/valid')
        a, b, c = i['token'].split('.')
        claims = json.loads(unb64u(b))
        claims['jti'] = 'tampered'
        i['token'] = '.'.join((a, b64u(canonical(claims, sort=False).encode()), c))
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'bad_signature'})

    def test_utf16_order_and_stringify(self):
        self.assertEqual(canonical({'\ue000': 1, '\U00010000': 2}), '{"\U00010000":2,"\ue000":1}')
        self.assertEqual(canonical('\ud800'), '"\\ud800"')
        self.assertEqual(canonical('\ud800\udc00'), '"\U00010000"')
        with self.assertRaises(Refusal):
            canonical(2**53)
        with self.assertRaises(Refusal):
            unb64u('Zh')  # Nonzero pad bits; canonical encoding of b'f' is Zg.

    def test_credential_changes_when_private_mission_changes(self):
        i = inputs('credential/decode')
        first = issue_credential(i, ISSUER_SEED)
        i['document']['nonce'] += '-changed'
        second = issue_credential(i, ISSUER_SEED)
        self.assertNotEqual(first, second)
        a = json.loads(unb64u(first.split('.')[1]))
        b = json.loads(unb64u(second.split('.')[1]))
        self.assertEqual(a['public_hash'], b['public_hash'])
        self.assertNotEqual(a['private_hash'], b['private_hash'])

    def test_unknown_constraint_policy(self):
        with self.assertRaisesRegex(Refusal, '^unknown_constraint$'):
            reject_unknown_constraints({'constraints': [{'type': 'unrecognized'}]})
        reject_unknown_constraints({'constraints': [{'type': 'eu.vertias.passcontrol.constraints.special.1'}]})

    def test_mission_unknown_fields_cannot_enter_private_commitment(self):
        i = inputs('credential/decode')
        i['document']['unapproved'] = 'must never be silently hashed or discarded'
        with self.assertRaisesRegex(Refusal, '^mission_keys$'):
            issue_credential(i, ISSUER_SEED)

    def test_mission_sets_have_one_commitment(self):
        i = inputs('credential/decode')
        i['document']['models'] = [{'provider': 'openai', 'model': 'model-b'},
                                   {'provider': 'openai', 'model': 'model-a'}]
        first = issue_credential(i, ISSUER_SEED)
        i['document']['models'] = list(reversed(i['document']['models'])) * 2
        self.assertEqual(issue_credential(i, ISSUER_SEED), first)
        # Public clause order is not a set; duplicate door/act is invalid.
        i['document']['public'] *= 2
        with self.assertRaisesRegex(Refusal, '^mission_duplicate$'):
            issue_credential(i, ISSUER_SEED)

    def test_mission_write_wildcard_and_noncanonical_workspace_refused(self):
        d = inputs('credential/decode')['document']
        d['services'] = [{'service': 'github', 'method': 'POST', 'path': '/repos/**'}]
        with self.assertRaisesRegex(Refusal, '^mission_service$'):
            normalize_mission(d)
        d['services'][0]['method'] = 'GET'
        normalize_mission(d)
        d['tools'] = [{'kind': 'workspace', 'root': '/repo/../other', 'write': True}]
        with self.assertRaisesRegex(Refusal, '^mission_tool$'):
            normalize_mission(d)

    def test_sdk_currency_preflight_is_syntax_only(self):
        self.assertTrue(operation({'act': 'buy', 'commit': True,
                                   'amount': {'value': 0, 'currency': 'ZZZ', 'ignored': 1}}))
        self.assertFalse(operation({'act': 'buy', 'commit': True,
                                    'amount': {'value': 0, 'currency': 'eur'}}))

    def test_failed_unknown_key_refresh_retains_initial_classification(self):
        i = inputs('token/unknown_key')
        i['transportResponses'].append({'url': i['transportResponses'][0]['url'], 'error': 'offline'})
        self.assertEqual(evaluate(i, ISSUER_SEED), {'ok': False, 'reason': 'unknown_key'})

    def test_legacy_live_status_is_not_strict_token_validation(self):
        for body, expected in [({'data': {'status': 'active'}}, None),
                               ({'data': {'status': 'suspended'}}, 'revoked'),
                               ({'data': {'status': ''}}, 'revoked'),
                               ({'status': 'active'}, 'status_unavailable'),
                               ({'data': {'status': 1}}, 'status_unavailable')]:
            with self.subTest(body=body):
                i = inputs('token/status_unavailable')
                a, b, _ = i['token'].split('.')
                claims = json.loads(unb64u(b))
                claims['iat'] = i['now'] + 1000  # Legacy does not inspect iat.
                message = (a + '.' + b64u(canonical(claims, sort=False).encode())).encode()
                i['token'] = message.decode() + '.' + b64u(ed25519.sign(ISSUER_SEED, message))
                i['transportResponses'][-1] = {
                    'url': i['trustedIssuer'] + '/api/verify/' + claims['sub'], 'body': body}
                result = evaluate(i, ISSUER_SEED)
                self.assertEqual(result, {'ok': False, 'reason': expected} if expected
                                 else {'ok': True, 'claims': claims})


if __name__ == '__main__':
    unittest.main()
