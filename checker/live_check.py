# SPDX-License-Identifier: Apache-2.0
"""Opt-in Stamp live agent and independent verifier. Python 3.9+, no SDK imports.

Only main/run opens HTTPS connections. Tests inject an HTTP-shaped function.
Failures deliberately report contract field names and types, never response data.
"""
import base64
import json
import os
import re
import secrets
import sys
import time
import uuid
from urllib.parse import urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError

sys.dont_write_bytecode = True

import ed25519
import stamp

SCENARIOS = ('inside peek shape invalid_proof unsigned_intent cannot_count not_found '
             'not_started trial invalid_passport mandate_changed clause currency '
             'amount_without_currency per_act total count replay revoked expired stopped').split()
DOOR = 'https://shop.example'
# The runbook's one test clause, as the issuer's public mandate page words it.
FRESH_CLAUSE = 'May buy at https://shop.example up to 0.01 EUR per act up to 0.02 EUR in total, at most 2 acts,'
KNOWN_ANSWER_KEYS = ('decision', 'kind', 'clause', 'reason', 'remaining', 'narrowed_since', 'receipt', 'error')
PUBLIC_STATUSES = ('active', 'scheduled', 'expired', 'revoked', 'completed', 'stopped', 'trial')


class Failure(Exception):
    """Only locally authored, redacted diagnostic strings may enter this class."""


class NotRun(Exception):
    pass


def json_bytes(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':')).encode('utf-8')


def typename(value):
    return ('null' if value is None else 'boolean' if type(value) is bool else
            'object' if isinstance(value, dict) else 'array' if isinstance(value, list) else
            'string' if isinstance(value, str) else 'number' if type(value) in (int, float) else 'unknown')


def equal(field, actual, expected):
    if type(actual) is not type(expected):
        raise Failure(field + ': unexpected ' + typename(actual))
    if isinstance(expected, dict):
        if set(actual) != set(expected):
            raise Failure(field + ': unexpected object fields')
        for key in expected:
            # Keys here come only from the locally authored contract/expectation.
            equal(field + '.' + key, actual[key], expected[key])
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise Failure(field + ': unexpected array length')
        for a, e in zip(actual, expected):
            equal(field + '[]', a, e)
    elif actual != expected:
        raise Failure(field + ': unexpected ' + typename(actual))


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise Failure('transport.redirect: unexpected response')


def https_transport(method, url, headers, body):
    """No redirects, cookies or environment proxies. 10 second socket timeout.

    Response size is bounded and UTF-8 is strict. No exception/response body is
    propagated to output. A 429 never requires decoding an untrusted body.
    """
    from urllib.request import ProxyHandler
    request = Request(url, data=None if body is None else json_bytes(body),
                      headers=headers, method=method)
    try:
        response = build_opener(NoRedirect(), ProxyHandler({})).open(request, timeout=10)
    except HTTPError as error:
        response = error
    with response:
        if response.geturl() != url or 300 <= response.status < 400:
            raise Failure('transport.redirect: unexpected response')
        h = {k.lower(): v for k, v in response.headers.items()}
        if response.status == 429:
            return 429, h, None
        raw = response.read(65537)
        if len(raw) > 65536:
            raise Failure('transport.body: oversized string')
        return response.status, h, json.loads(raw.decode('utf-8'))


def signed_request(issuer, seed, passport, token, mid, act, amount, commit, now):
    intent = {'id': mid, 'act': act}
    if amount is not None:
        intent['amount'] = amount
    intent['commit'] = commit
    uri = DOOR + '/' + act
    directory = issuer + '/agents/' + passport + '/keys'
    components = ['"@authority"', '"@method"', '"@target-uri"',
                  '"signature-agent";key="pc"', '"agent-token"', '"passcontrol-act"']
    keyid = stamp.thumbprint({'crv': 'Ed25519', 'kty': 'OKP', 'x': passport})
    params = ('(' + ' '.join(components) + ');created=' + str(int(now)) +
              ';expires=' + str(int(now) + 300) + ';keyid="' + keyid +
              '";alg="ed25519";tag="passcontrol-mandate";nonce="' + stamp.b64u(secrets.token_bytes(24)) + '"')
    intent_header = stamp.b64u(json_bytes(intent))
    values = [urlsplit(uri).netloc, 'POST', uri, stamp.js_string(directory), token, intent_header]
    signature_base = '\n'.join(c + ': ' + v for c, v in zip(components, values))
    signature_base += '\n"@signature-params": ' + params
    signature = base64.b64encode(ed25519.sign(seed, signature_base.encode())).decode()
    return {'method': 'POST', 'targetUri': uri, 'headers': {
        'signature': 'pc=:' + signature + ':', 'signature-input': 'pc=' + params,
        'signature-agent': 'pc=' + stamp.js_string(directory), 'agent-token': token,
        'passcontrol-act': intent_header}}


def verify_receipt(token, answer, body, keys, issuer):
    try:
        h, c, sig, message = stamp.compact(token)
        stamp.jws_header(h, 'passcontrol-receipt+jwt')
        stamp.jws_verify(h, sig, message, keys)
    except (stamp.Refusal, ValueError, TypeError, KeyError):
        raise Failure('receipt.signature: invalid string')
    request = body['request']
    try:
        tc = stamp.compact(request['headers']['agent-token'])[1]
        intent = json.loads(stamp.unb64u(request['headers']['passcontrol-act']))
    except (stamp.Refusal, ValueError, TypeError, KeyError):
        raise Failure('request.proof: invalid object')
    inside = answer.get('decision') == 'inside'
    fixed = {'iss': issuer, 'ver': 5, 'sub': tc['sub'], 'agid': tc['agid'],
             'auth': {'kind': 'door_act'}, 'prov': 'door', 'mdl': None, 'cls': 'door',
             'mth': body['act'].upper(), 'path': DOOR, 'use': {'in': 0, 'out': 0},
             'cost': 0, 'res': {'status': 'counted' if inside else 'outside', 'http': 200}, 'lat': 0}
    for key, value in fixed.items():
        equal('receipt.' + key, c.get(key), value)
    for key in ('iat',):
        if type(c.get(key)) is not int or not 0 <= c[key] <= stamp.SAFE:
            raise Failure('receipt.' + key + ': invalid ' + typename(c.get(key)))
    if not isinstance(c.get('jti'), str) or not c['jti'] or any(k in c for k in ('vjti', 'end')):
        raise Failure('receipt.claims: invalid object')
    door = c.get('door')
    if not isinstance(door, dict):
        raise Failure('receipt.door: invalid ' + typename(door))
    expected = {'kind': 'special', 'act': body['act'], 'clause': answer.get('clause'),
                'where': DOOR, 'signature_hash': stamp.digest(request['headers']['signature']),
                'claimed': tc['mnd']['hash']}
    if 'amount' in body:
        expected['amount'] = body['amount']
    if not inside:
        expected['reason'] = answer['reason']
    for key, value in expected.items():
        equal('receipt.door.' + key, door.get(key), value)
    for key in ('amount', 'reason'):
        if key not in expected and key in door:
            raise Failure('receipt.door.' + key + ': unexpected ' + typename(door[key]))
    if not re.fullmatch('[a-f0-9]{64}', str(door.get('current', ''))):
        raise Failure('receipt.door.current: invalid string')
    if answer.get('reason') != 'mandate_changed':
        equal('receipt.door.current', door['current'], tc['mnd']['hash'])
    else:
        equal('narrowed_since', answer.get('narrowed_since'), tc['mnd']['hash'])
        if door['current'] == tc['mnd']['hash']:
            raise Failure('receipt.door.current: unexpected string')
    # door.at is when the check began, iat when the receipt was signed (SPEC: t0 = at*1000).
    at = door.get('at')
    if type(at) is not int or not 0 <= c['iat'] - at <= 60:
        raise Failure('receipt.door.at: invalid ' + typename(at))
    equal('receipt.t0', c.get('t0'), at * 1000)
    msn = c.get('msn')
    if not isinstance(msn, dict) or set(msn) != {'id', 'h', 'd'}:
        raise Failure('receipt.msn: invalid object')
    equal('receipt.msn.id', msn.get('id'), intent['id'])
    equal('receipt.msn.d', msn.get('d'), 'in' if inside else 'out')
    if not isinstance(msn.get('h'), str) or not re.fullmatch('[a-f0-9]{64}', msn['h']):
        raise Failure('receipt.msn.h: invalid string')


def verify_answer(status, headers, answer, expected, body, keys, issuer):
    if status == 429:
        raise NotRun('rate limited; wait at least 60 seconds and use a fresh mandate')
    if 'no-store' not in [s.strip().lower() for s in headers.get('cache-control', '').split(',')]:
        raise Failure('cache-control: missing no-store string')
    if not isinstance(answer, dict):
        raise Failure('answer: unexpected ' + typename(answer))
    if status != expected.get('_status', 200):
        raise Failure('status: unexpected HTTP ' + str(int(status)))
    allowed = {'apiVersion', 'notPermission', 'sandbox', 'receipt'} | {k for k in expected if not k.startswith('_')}
    extra = set(answer) - allowed
    if extra:
        # Only names from this fixed list are printed; anything else stays '?'.
        named = sorted(k for k in extra if k in KNOWN_ANSWER_KEYS)
        raise Failure('answer.' + (','.join(named) if named else '?') + ': unexpected field')
    for key, value in expected.items():
        if key.startswith('_') or key == 'receipt':
            continue
        equal(key, answer.get(key), value)
    # The receipt field in recorded expectations means presence, never equality:
    # live ids/timestamps/signatures are generated independently by the issuer.
    required = (expected.get('decision') == 'inside' and body.get('commit') is True) or 'receipt' in expected
    if required and 'receipt' not in answer:
        raise Failure('receipt: required string absent')
    if 'receipt' in answer and (expected.get('decision') in ('revoked', 'expired', 'stopped') or
                                expected.get('reason') in ('shape', 'invalid_proof', 'unsigned_intent',
                                                           'not_found', 'not_started', 'trial', 'invalid_passport')):
        raise Failure('receipt: unexpected string')
    if 'receipt' in answer:
        verify_receipt(answer['receipt'], answer, body, keys, issuer)
    if expected.get('decision') == 'inside' and not body.get('commit') and 'receipt' in answer:
        raise Failure('receipt: unexpected string')


class Runner:
    def __init__(self, env, transport, sleep, clock):
        self.env, self.transport, self.sleep, self.clock = env, transport, sleep, clock
        self.issuer = env.get('STAMP_ISSUER', 'https://passcontrol.vertias.eu')
        if env.get('STAMP_SCENARIO') and env['STAMP_SCENARIO'] not in ('trial', 'revoked', 'expired', 'mandate_changed', 'not_started'):
            raise Failure('configuration.scenario: unsupported string')
        self.keys = []
        self.results = {}
        self.last_call = None
        self.seed = stamp.unb64u(env['STAMP_PASSPORT_SECRET'])
        if len(self.seed) != 32:
            raise Failure('configuration.secret: invalid string')
        self.passport = stamp.b64u(ed25519.public_key(self.seed))
        if env.get('STAMP_PASSPORT_ID', self.passport) != self.passport:
            raise Failure('configuration.passport: unexpected string')
        if stamp.origin(self.issuer) != self.issuer:
            raise Failure('configuration.issuer: invalid string')
        host = urlsplit(self.issuer).hostname
        if self.issuer != 'https://passcontrol.vertias.eu' and not host.endswith('.vercel.app') and env.get('STAMP_ALLOW_OTHER_ISSUER') != '1':
            raise Failure('configuration.issuer: not allowlisted string')
        self.mid = env.get('STAMP_' + env.get('STAMP_SCENARIO', '').upper() + '_MANDATE_ID') or env['STAMP_MANDATE_ID']
        if not re.fullmatch('[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', self.mid):
            raise Failure('configuration.mandate: invalid string')

    def require_fresh_clause(self):
        status, _, view = self.call('GET', '/api/public/v1/mandates/' + self.mid)
        data = view.get('data') if isinstance(view, dict) else None
        state = data.get('status') if isinstance(data, dict) else None
        if status != 200 or state not in PUBLIC_STATUSES:
            raise NotRun('mandate public page unreadable; check the mandate ID')
        if state != 'active':
            raise NotRun('mandate is ' + state + ', not active; create a fresh test mandate')
        sentences = data.get('sentences')
        if not (isinstance(sentences, list) and len(sentences) == 1 and isinstance(sentences[0], str)
                and sentences[0].startswith(FRESH_CLAUSE)):
            raise NotRun('mandate clause differs from the runbook test clause (0.01 / 0.02 EUR, 2 acts, Buy at https://shop.example)')

    def call(self, method, path, body=None, headers=None):
        # Pace ALL requests (including mint/control), not just /check: <= 12/min.
        if self.last_call is not None:
            self.sleep(max(0, 5 - (self.clock() - self.last_call)))
        self.last_call = self.clock()
        try:
            result = self.transport(method, self.issuer + path,
                                    headers or {'content-type': 'application/json'}, body)
        except (Failure, NotRun):
            raise
        except Exception:
            raise Failure('transport: unavailable response')
        if result[0] == 429:
            raise NotRun('rate limited; wait at least 60 seconds and use a fresh mandate')
        if 300 <= result[0] < 400:
            raise Failure('transport.redirect: unexpected response')
        return result

    def token(self, mid=None):
        payload = json_bytes({'passport_id': self.passport, 'ts': int(self.clock() * 1000),
                              'nonce': stamp.b64u(secrets.token_bytes(24)), 'aud': DOOR,
                              'ttl': 900, 'purpose': 'agent-token'})
        status, _, answer = self.call('POST', '/api/auth/agent-token', {
            'payload': stamp.b64u(payload), 'signature': stamp.b64u(ed25519.sign(self.seed, payload))})
        if status != 200 or not isinstance(answer, dict) or not isinstance(answer.get('token'), str):
            raise Failure('mint.token: required string absent')
        self.verify_token(answer['token'], mid or self.mid)
        return answer['token']

    def verify_token(self, token, mid):
        try:
            stamp.verify_token({'token': token, 'now': int(self.clock()), 'trustedIssuer': self.issuer,
                                'verifierOptions': {'audience': DOOR, 'maxAgeSeconds': 900}},
                               stamp.Transport([{'url': self.issuer + '/.well-known/jwks.json',
                                                 'body': {'keys': self.keys}}]))
            c = stamp.compact(token)[1]
            equal('token.sub', c.get('sub'), self.passport)
            equal('token.mnd.id', c.get('mnd', {}).get('id'), mid)
        except (stamp.Refusal, ValueError, KeyError, TypeError):
            raise Failure('token: invalid string')

    def body(self, token, act='buy', value=1, commit=False, mid=None):
        mid = mid or self.mid
        amount = {'value': value, 'currency': 'EUR'} if value is not None else None
        request = signed_request(self.issuer, self.seed, self.passport, token, mid, act, amount, commit, self.clock())
        body = {'request': request, 'act': act}
        if amount is not None:
            body['amount'] = amount
        body['commit'] = commit
        return body

    def check(self, body, expected, mid=None):
        status, headers, answer = self.call('POST', '/api/public/v1/mandates/' + (mid or self.mid) + '/check', body)
        verify_answer(status, headers, answer, expected, body, self.keys, self.issuer)
        equal('apiVersion', answer.get('apiVersion'), 'v1')
        equal('notPermission', answer.get('notPermission'), stamp.NOTICE)
        return answer

    def scenario(self, name, fn):
        try:
            fn()
            self.results[name] = ('PASS', 'verified')
        except NotRun as error:
            self.results[name] = ('NOT RUN', str(error))
        except Failure as error:
            self.results[name] = ('FAIL', str(error))
        except Exception:
            self.results[name] = ('FAIL', 'answer: invalid response')

    def outside(self, reason, clause=None):
        return {'decision': 'outside', 'kind': 'special', 'clause': clause, 'reason': reason}

    def execute(self):
        status, _, jwks = self.call('GET', '/.well-known/jwks.json')
        if status != 200 or not isinstance(jwks, dict) or not isinstance(jwks.get('keys'), list):
            raise Failure('jwks.keys: required array absent')
        self.keys = jwks['keys']
        selected = self.env.get('STAMP_SCENARIO')
        if not selected:
            self.require_fresh_clause()
        if selected:
            self.results = {name: ('NOT RUN', 'single owner-state scenario selected') for name in SCENARIOS}
            def owner_state():
                prepared = self.env.get('STAMP_' + selected.upper() + '_TOKEN')
                if not prepared:
                    if selected == 'not_started':
                        raise NotRun('public form starts immediately; mint omits future mandate reference')
                    prepared = self.token()
                    if selected in ('revoked', 'expired', 'mandate_changed'):
                        if not sys.stdin.isatty():
                            raise NotRun('owner transition requires interactive terminal or pre-change token environment input')
                        instructions = {
                            'revoked': 'Revoke this disposable mandate using the owner control command in the runbook now.',
                            'expired': 'Wait for the prepared clause Until time to pass now.',
                            'mandate_changed': 'Narrow the clause per-act cap from 0.01 to 0.00 in the dashboard now.'}
                        input(instructions[selected] + ' Press Enter within the 900-second token lifetime: ')
                self.verify_token(prepared, self.mid)
                expected = ({'decision': selected, 'kind': 'special'} if selected in ('revoked', 'expired') else self.outside(selected))
                if selected == 'mandate_changed':
                    expected['narrowed_since'] = stamp.compact(prepared)[1]['mnd']['hash']
                self.check(self.body(prepared), expected)
            self.scenario(selected, owner_state)
            return
        token = self.token()
        def inside(clause, remaining):
            return {'decision': 'inside', 'kind': 'special', 'clause': clause, 'remaining': remaining}
        self.scenario('shape', lambda: self.check({'act': 'buy', 'commit': False},
                      {'_status': 400, 'error': {'code': 'invalid_request'}}))
        b = self.body(token)
        del b['amount']['currency']
        self.scenario('amount_without_currency', lambda: self.check(b, {'_status': 400, 'error': {'code': 'invalid_request'}}))
        b = self.body(token)
        b['request']['headers']['signature'] = 'pc=:' + base64.b64encode(bytes(64)).decode() + ':'
        self.scenario('invalid_proof', lambda: self.check(b, self.outside('invalid_proof')))
        b = self.body(token)
        b['commit'] = True
        self.scenario('unsigned_intent', lambda: self.check(b, self.outside('unsigned_intent')))
        self.scenario('clause', lambda: self.check(self.body(token, 'sign_up', None), self.outside('clause')))
        # Sign the foreign currency itself, so this reaches currency, not unsigned_intent.
        b = self.body(token)
        b['amount']['currency'] = 'USD'
        b['request'] = signed_request(self.issuer, self.seed, self.passport, token, self.mid, 'buy', b['amount'], False, self.clock())
        self.scenario('currency', lambda: self.check(b, self.outside('currency', 0)))
        self.scenario('per_act', lambda: self.check(self.body(token, value=2), self.outside('per_act', 0)))
        peek = self.body(token)
        self.scenario('peek', lambda: self.check(peek, inside(0, {'amount': 2, 'currency': 'EUR', 'count': 2})))
        self.scenario('replay', lambda: self.check(peek, self.outside('replay', 0)))
        used = self.results['peek'][0] == 'FAIL' and self.results['peek'][1].startswith('remaining')
        if used:
            self.results['peek'] = ('FAIL', self.results['peek'][1] + ' (a used mandate looks like this; create a fresh one)')
        commit = self.body(token, value=1, commit=True)
        def commit_and_replay():
            first = self.check(commit, inside(0, {'amount': 1, 'currency': 'EUR', 'count': 1}))
            self.check(self.body(token, value=1, commit=True), inside(0, {'amount': 0, 'currency': 'EUR', 'count': 0}))
            again = self.check(commit, inside(0, {'amount': 1, 'currency': 'EUR', 'count': 1}))
            equal('replay.receipt', again.get('receipt'), first.get('receipt'))
        if used:
            self.results['inside'] = ('NOT RUN', 'peek showed a used mandate; commits skipped')
        else:
            self.scenario('inside', commit_and_replay)
        if self.results['inside'][0] == 'PASS':
            self.scenario('total', lambda: self.check(self.body(token), self.outside('total', 0)))
            self.scenario('count', lambda: self.check(self.body(token, value=0), self.outside('count', 0)))
        else:
            for name in ('total', 'count'):
                self.results[name] = ('NOT RUN', 'needs both commits from check/inside; use a fresh mandate')
        self.results['cannot_count'] = ('NOT RUN', 'cannot safely cause storage or counter failure from outside')
        def random_uuid():
            random_id = str(uuid.uuid4())
            self.check(self.body(token, mid=random_id), self.outside('invalid_proof'), random_id)
            raise NotRun('random UUID proved invalid_proof before lookup; requires issuer-signed pass for absent mandate')
        self.scenario('not_found', random_uuid)
        self.results['invalid_passport'] = ('NOT RUN', 'requires ownership change after mint; retired key usually fails invalid_proof first')
        for name in ('trial', 'revoked', 'expired', 'not_started', 'mandate_changed'):
            mid = self.env.get('STAMP_' + name.upper() + '_MANDATE_ID')
            prepared = self.env.get('STAMP_' + name.upper() + '_TOKEN')
            if name == 'trial' and mid and not prepared:
                try:
                    prepared = self.token(mid)
                except (Failure, NotRun) as error:
                    self.results[name] = ('FAIL' if isinstance(error, Failure) else 'NOT RUN', str(error))
                    continue
            if not mid or not prepared:
                self.results[name] = ('NOT RUN', 'requires owner-prepared mandate ID and pre-change door pass; see runbook')
                continue
            def optional(name=name, mid=mid, prepared=prepared):
                self.verify_token(prepared, mid)
                expected = ({'decision': name, 'kind': 'special'} if name in ('revoked', 'expired') else self.outside(name))
                if name == 'mandate_changed':
                    expected['narrowed_since'] = stamp.compact(prepared)[1]['mnd']['hash']
                self.check(self.body(prepared, mid=mid), expected, mid)
            self.scenario(name, optional)
        if self.env.get('STAMP_PASSCONTROL_STOP') == '1' and self.env.get('PC_CONTROL_KEY'):
            from live_passcontrol_stop import stopped
            self.scenario('stopped', lambda: stopped(self, lambda: self.check(self.body(token), {'decision': 'stopped', 'kind': 'special'})))
        else:
            self.results['stopped'] = ('NOT RUN', 'optional PassControl stop adapter disabled')


def run(env=None, transport=https_transport, sleep=time.sleep, clock=time.time):
    env = os.environ if env is None else env
    results = {}
    if not env.get('STAMP_PASSPORT_SECRET') or not (env.get('STAMP_MANDATE_ID') or env.get('STAMP_' + env.get('STAMP_SCENARIO', '').upper() + '_MANDATE_ID')):
        results = {name: ('NOT RUN', 'requires STAMP_PASSPORT_SECRET and STAMP_MANDATE_ID; see runbook') for name in SCENARIOS}
    else:
        runner = None
        try:
            runner = Runner(env, transport, sleep, clock)
            runner.execute()
        except (Failure, NotRun) as error:
            outcome = 'FAIL' if isinstance(error, Failure) else 'NOT RUN'
            results = {name: (outcome, str(error)) for name in SCENARIOS}
        except Exception:
            results = {name: ('FAIL', 'configuration: invalid input') for name in SCENARIOS}
        if runner is not None:
            results.update(runner.results)
    for name in SCENARIOS:
        status, reason = results[name]
        print(status + ' check/' + name + ' ' + reason)
    counts = {status: sum(v[0] == status for v in results.values()) for status in ('PASS', 'FAIL', 'NOT RUN')}
    print('SUMMARY PASS=%d FAIL=%d NOT RUN=%d TOTAL=21' % (counts['PASS'], counts['FAIL'], counts['NOT RUN']))
    return int(counts['FAIL'] > 0)


if __name__ == '__main__':
    raise SystemExit(run())
