"""Independent, offline Stamp v1 vector checker. No product imports or network I/O."""
import base64
import copy
import datetime
import hashlib
import ipaddress
import json
import math
import re
from urllib.parse import urlsplit, urlunsplit

import ed25519

# Stamp v1 pinned currency set, read from the published list (spec: Currency set).
with open(__import__('os').path.join(__import__('os').path.dirname(__file__), '..', 'vectors', 'currencies.json')) as _f:
    MANDATE_CURRENCIES = frozenset(json.load(_f)['currencies'])

NOTICE = 'A valid passport is not permission; the receiving service decides.'
SAFE = 2**53 - 1
TOKEN_VERSION = 1  # Spec: The door pass (Agent-Token).
REVOCATION_VERSION = 1  # Spec: signed revocation list in The door pass.
LEGACY_MAX_VERSION = 5  # Spec: Legacy online passport status (shared receipt gate).
ACTS = {'read', 'create', 'buy', 'send_message', 'sign_up'}
LABEL = r'[a-z*][a-z0-9_.*-]*'


class Refusal(Exception):
    pass


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def b64u(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def unb64u(value):
    require(isinstance(value, str) and re.fullmatch(r'[A-Za-z0-9_-]+', value), 'malformed')
    try:
        data = base64.b64decode(value + '=' * (-len(value) % 4), altchars=b'-_', validate=True)
    except ValueError:
        raise Refusal('malformed')
    require(b64u(data) == value, 'malformed')
    return data


def js_string(value):
    # JSON.stringify combines UTF-16 surrogate pairs and escapes lone surrogates.
    value = value.encode('utf-16-le', 'surrogatepass').decode('utf-16-le', 'surrogatepass')
    quoted = json.dumps(value, ensure_ascii=False)
    return ''.join('\\u%04x' % ord(c) if 0xD800 <= ord(c) <= 0xDFFF else c for c in quoted)


def canonical(value, sort=True):
    if value is None:
        return 'null'
    if type(value) is bool:
        return 'true' if value else 'false'
    if safe_int(value):
        return str(int(value))
    if isinstance(value, str):
        return js_string(value)
    if isinstance(value, list):
        return '[' + ','.join(canonical(v, sort) for v in value) + ']'
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode('utf-16-be', 'surrogatepass')) if sort else value
        return '{' + ','.join(js_string(k) + ':' + canonical(value[k], sort) for k in keys) + '}'
    raise Refusal('claims')


def digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def safe_int(value):
    return (type(value) in (int, float) and abs(value) <= SAFE
            and (type(value) is int or value.is_integer()))


def positive(value):
    return type(value) in (int, float) and math.isfinite(value) and value > 0


def origin(value):
    """Canonical ASCII origin, with the spec's optional final slash."""
    if not isinstance(value, str) or not value.isascii():
        return None
    try:
        u = urlsplit(value)
        host = u.hostname
        if (u.scheme != 'https' or not host or u.username is not None or u.password is not None
                or u.query or u.fragment or u.path not in ('', '/') or host.endswith('.')
                or any(p.startswith('xn--') for p in host.split('.')) or u.port == 443):
            return None
        authority = ('[' + host + ']') if ':' in host else host
        if u.port is not None:
            authority += ':' + str(u.port)
        result = 'https://' + authority
        return result if value in (result, result + '/') else None
    except ValueError:
        return None


def target(value):
    # Fixture URLs are canonical ASCII. Reject unsupported spelling rather than
    # silently substituting urllib behavior for JavaScript's WHATWG URL parser.
    require(isinstance(value, str) and value.isascii() and not re.search(r'[\s\\]', value), 'malformed')
    try:
        u = urlsplit(value)
        require(u.scheme == 'https' and u.hostname and u.username is None and u.password is None
                and not u.fragment and '#' not in value, 'malformed')
        host = u.hostname
        authority = '[' + host + ']' if ':' in host else host
        if u.port not in (None, 443):
            authority += ':' + str(u.port)
        href = urlunsplit(('https', authority, u.path or '/', u.query, ''))
        require(href == value, 'malformed')
        return authority, href, 'https://' + authority
    except ValueError:
        raise Refusal('malformed')


def public_host(host):
    if ':' in host or '.' not in host or host.endswith(('.localhost', '.local', '.internal')):
        return False
    try:
        ip = ipaddress.IPv4Address(host)
    except ipaddress.AddressValueError:
        return host != 'localhost'
    a, b, _, _ = ip.packed
    return not (a in (0, 10, 127) or a >= 224 or (a == 169 and b == 254)
                or (a == 172 and 16 <= b <= 31) or (a == 192 and b in (0, 168))
                or (a == 100 and 64 <= b <= 127) or (a == 198 and b in (18, 19)))


def thumbprint(jwk):
    return b64u(hashlib.sha256(canonical({k: jwk[k] for k in ('crv', 'kty', 'x')}).encode()).digest())


def jwk_public(jwk):
    require(isinstance(jwk, dict) and jwk.get('kty') == 'OKP' and jwk.get('crv') == 'Ed25519'
            and 'd' not in jwk and jwk.get('alg', 'EdDSA') == 'EdDSA'
            and jwk.get('use', 'sig') == 'sig', 'unknown_key')
    try:
        key = unb64u(jwk.get('x'))
    except Refusal:
        raise Refusal('unknown_key')
    require(len(key) == 32 and ed25519.eligible(key), 'unknown_key')
    return key


class Transport:
    """In-memory response adapter; repeat last URL response for an unknown-kid retry.

    The vectors supply decoded bodies, not HTTP bytes, timings or cache events.
    This validates their represented size/shape, not real network enforcement.
    """
    def __init__(self, responses):
        self.responses = copy.deepcopy(responses)
        self.last = {}

    def get(self, url, reason, cap=65536, media=None):
        entry = next((r for r in self.responses if r['url'] == url), None)
        if entry is not None:
            self.responses.remove(entry)
            self.last[url] = entry
        else:
            entry = self.last.get(url)
        require(entry is not None and 'error' not in entry, reason)
        require(not media or entry.get('mediaType') == media, reason)
        body = entry.get('body')
        raw = body if isinstance(body, str) else canonical(body, sort=False)
        require(len(raw.encode('utf-8')) <= cap, reason)
        return copy.deepcopy(body)


def compact(token):
    require(isinstance(token, str) and len(token) <= 65536 and token.count('.') == 2, 'malformed')
    a, b, c = token.split('.')
    try:
        header, claims = json.loads(unb64u(a)), json.loads(unb64u(b))
        signature = unb64u(c)
    except (ValueError, UnicodeError):
        raise Refusal('malformed')
    require(isinstance(header, dict) and isinstance(claims, dict) and len(signature) == 64, 'malformed')
    return header, claims, signature, (a + '.' + b).encode('ascii')


def jws_header(header, typ):
    require(header.get('alg') == 'EdDSA' and 'crit' not in header and 'b64' not in header, 'bad_signature')
    require(isinstance(header.get('kid'), str) and bool(header['kid']), 'unknown_key')
    require(header.get('typ') == typ, 'wrong_type')


def jws_verify(header, signature, message, keys):
    require(isinstance(keys, list), 'jwks_unreachable')
    candidates = []
    for key in keys:
        if isinstance(key, dict) and key.get('kid') == header['kid']:
            try:
                candidates.append(jwk_public(key))
            except Refusal:
                pass
    require(bool(candidates), 'unknown_key')
    require(any(ed25519.verify(key, message, signature) for key in candidates), 'bad_signature')


def verify_token(i, transport):
    options = i['verifierOptions']
    if options.get('requireOnline'):
        return verify_legacy_token(i, transport)
    age = options.get('maxAgeSeconds', 300)
    require(isinstance(options.get('audience'), str) and bool(options['audience']) and positive(age)
            and ('revocation' not in options or positive(options['revocation'].get('maxAgeSeconds'))), 'invalid_options')
    h, c, sig, message = compact(i['token'])
    issuer = c.get('iss')
    require(origin(issuer) == issuer and issuer == i['trustedIssuer'], 'untrusted_issuer')
    jws_header(h, 'passcontrol-agent+jwt')
    require(not (type(c.get('ver')) in (int, float) and c['ver'] > TOKEN_VERSION), 'unsupported_version')
    url = issuer + '/.well-known/jwks.json'
    keys = transport.get(url, 'jwks_unreachable')
    require(isinstance(keys, dict) and isinstance(keys.get('keys'), list), 'jwks_unreachable')
    try:
        jws_verify(h, sig, message, keys['keys'])
    except Refusal as error:
        if str(error) != 'unknown_key':
            raise
        try:
            keys = transport.get(url, 'jwks_unreachable')
        except Refusal:
            raise Refusal('unknown_key')
        jws_verify(h, sig, message, keys.get('keys'))
    require(c.get('aud') == options['audience'], 'wrong_audience')
    require(all(isinstance(c.get(k), str) and c[k] for k in ('sub', 'agid', 'jti'))
            and all(safe_int(c.get(k)) for k in ('iat', 'exp'))
            and ('nbf' not in c or safe_int(c['nbf'])) and c['exp'] > c['iat']
            and safe_int(c.get('ver')) and c['ver'] == TOKEN_VERSION, 'claims')
    now = i['now']
    require(c['exp'] > now, 'expired')
    require(c['iat'] <= now and c.get('nbf', now) <= now, 'not_yet_valid')
    require(now - c['iat'] <= age, 'too_old')
    owner = c.get('own')
    if owner is not None:
        require(isinstance(owner, dict) and owner.get('kind') in ('self_attested', 'domain', 'github', 'idv')
                and isinstance(owner.get('sub'), str) and owner['sub']
                and owner.get('tier') in ('unverified', 'domain', 'github', 'idv')
                and (owner.get('vat') is None or isinstance(owner['vat'], str)), 'claims')
    if 'mnd' in c:
        m = c['mnd']
        require(isinstance(m, dict) and set(m) == {'id', 'hash'}
                and isinstance(m['id'], str) and re.fullmatch('[a-f0-9-]{36}', m['id'])
                and isinstance(m['hash'], str) and re.fullmatch('[a-f0-9]{64}', m['hash']), 'claims')
    if 'revocation' in options:
        try:
            crl = transport.get(issuer + '/.well-known/passport-revocations', 'revocation_unavailable', 1048576)
            rh, rc, rs, rm = compact(crl)
            jws_header(rh, 'passcontrol-crl+jws')
            jws_verify(rh, rs, rm, keys['keys'])
            require(rc.get('iss') == issuer and rc.get('fmt') == 'passcontrol.revocations'
                    and safe_int(rc.get('v')) and rc['v'] == REVOCATION_VERSION and safe_int(rc.get('iat'))
                    and isinstance(rc.get('entries'), list), 'revocation_unavailable')
            entries = []
            for e in rc['entries']:
                require(isinstance(e, dict) and isinstance(e.get('id'), str), 'revocation_unavailable')
                at = datetime.datetime.fromisoformat(e['notValidAfter'].replace('Z', '+00:00')).timestamp()
                entries.append((e['id'], at))
        except (Refusal, ValueError, KeyError, TypeError):
            raise Refusal('revocation_unavailable')
        require(rc['iat'] <= now and now - rc['iat'] <= options['revocation']['maxAgeSeconds'], 'stale_revocations')
        require(not any(pid == c['sub'] and at < now for pid, at in entries), 'revoked')
    result = dict(ok=True, passport=c['sub'], owner=owner, tier=owner['tier'] if owner else 'unverified',
                  issuer=issuer, notPermission=NOTICE)
    if 'mnd' in c:
        result['mnd'] = c['mnd']
    return result


def verify_legacy_token(i, transport):
    """Spec: Legacy online passport status; intentionally separate claim rules."""
    options = i['verifierOptions']
    require(bool(options.get('audience')), 'wrong_audience')
    h, c, sig, message = compact(i['token'])
    jws_header(h, 'passcontrol-agent+jwt')
    issuer = c.get('iss')
    require(issuer == i['trustedIssuer'], 'untrusted_issuer')
    require(not (type(c.get('ver')) in (int, float) and c['ver'] > LEGACY_MAX_VERSION), 'unsupported_version')
    url = issuer + '/.well-known/jwks.json'
    keys = transport.get(url, 'jwks_unreachable')
    require(isinstance(keys, dict) and isinstance(keys.get('keys'), list), 'jwks_unreachable')
    try:
        jws_verify(h, sig, message, keys['keys'])
    except Refusal as error:
        if str(error) != 'unknown_key':
            raise
        try:
            fresh = transport.get(url, 'jwks_unreachable')
        except Refusal:
            raise Refusal('unknown_key')
        jws_verify(h, sig, message, fresh.get('keys'))
    require(c.get('aud') == options['audience'], 'wrong_audience')
    require(type(c.get('exp')) in (int, float) and c['exp'] > i['now'], 'expired')
    # Corpus passports are canonical base64url; no URL escaping is necessary.
    body = transport.get(issuer + '/api/verify/' + c['sub'], 'status_unavailable')
    data = body.get('data') if isinstance(body, dict) else None
    status = data.get('status') if isinstance(data, dict) else None
    require(isinstance(status, str), 'status_unavailable')
    require(status == 'active', 'revoked')
    return {'ok': True, 'claims': c}


def verify_request(i, transport):
    options = i['verifierOptions']
    age = options.get('maxAgeSeconds', 300)
    require(positive(age), 'invalid_options')
    request = i['request']
    headers = request['headers']
    for name in ('signature', 'signature-input', 'signature-agent'):
        require(isinstance(headers.get(name), str) and 0 < len(headers[name]) <= 8192, 'malformed')
    authority, uri, _ = target(request['targetUri'])
    parsed = re.fullmatch('(' + LABEL + r')=(\([^)]*\))((?:;[a-z]+=(?:"[^"\\]*"|[0-9]+))+)', headers['signature-input'])
    require(parsed, 'malformed')
    label, inner, tail = parsed.groups()
    components = re.findall(r'"[^"\\]+"(?:;key="[^"\\]+")?', inner[1:-1])
    require(' '.join(components) == inner[1:-1], 'malformed')
    expected = ['"@authority"', '"@method"', '"@target-uri"', '"signature-agent";key="' + label + '"']
    expected += ['"' + name + '"' for name in ('agent-token', 'passcontrol-act') if name in headers]
    require(len(components) == len(expected) and set(components) == set(expected), 'malformed')
    pairs = re.findall(r';([a-z]+)=("[^"\\]*"|[0-9]+)', tail)
    params = dict(pairs)
    require(len(pairs) == 6 and set(params) == {'created', 'expires', 'keyid', 'alg', 'tag', 'nonce'}, 'malformed')
    for k in ('created', 'expires'):
        require(re.fullmatch(r'(?:0|[1-9][0-9]{0,14})', params[k]), 'malformed')
    has_mandate = False
    if 'agent-token' in headers:
        try:
            payload = headers['agent-token'].split('.')[1]
            unverified = json.loads(unb64u(payload))
            has_mandate = isinstance(unverified, dict) and 'mnd' in unverified
        except (Refusal, ValueError, IndexError):
            pass
    require(params['tag'] == ('"passcontrol-mandate"' if has_mandate else '"web-bot-auth"'), 'malformed')
    require(re.fullmatch(r'"[A-Za-z0-9_-]{22,128}"', params['nonce']), 'malformed')
    require(params['alg'] == '"ed25519"', 'unsupported_algorithm')
    created, expires, now = int(params['created']), int(params['expires']), i['now']
    require(expires > now and expires > created, 'expired')
    require(created <= now, 'not_yet_valid')
    require(now - created <= age and expires - created <= age, 'too_old')
    keyid = params['keyid'][1:-1] if params['keyid'].startswith('"') else ''
    try:
        require(len(keyid) == 43 and len(unb64u(keyid)) == 32, 'unknown_key')
    except Refusal:
        raise Refusal('unknown_key')
    directory_match = re.fullmatch(re.escape(label) + r'="(https://[^"\\]+)"', headers['signature-agent'])
    require(directory_match, 'untrusted_issuer')
    directory = directory_match[1]
    d = urlsplit(directory)
    issuer = 'https://' + d.netloc
    path_match = re.fullmatch(r'/agents/([A-Za-z0-9_-]{43})/keys', d.path)
    require(origin(issuer) == issuer and issuer == i['trustedIssuer'] and path_match
            and not d.query and not d.fragment and public_host(d.hostname), 'untrusted_issuer')
    passport = path_match[1]
    try:
        require(ed25519.eligible(unb64u(passport)), 'untrusted_issuer')
    except Refusal:
        raise Refusal('untrusted_issuer')
    signature_match = re.fullmatch(re.escape(label) + r'=:([A-Za-z0-9+/]+==):', headers['signature'])
    require(signature_match, 'malformed')
    try:
        signature = base64.b64decode(signature_match[1], validate=True)
    except ValueError:
        raise Refusal('malformed')
    require(len(signature) == 64 and base64.b64encode(signature).decode() == signature_match[1], 'malformed')
    document = transport.get(directory, 'directory_unavailable', media='application/http-message-signatures-directory+json')
    require(isinstance(document, dict) and isinstance(document.get('keys'), list), 'directory_unavailable')
    selected = [k for k in document['keys'] if isinstance(k, dict) and k.get('kid') == keyid]
    require(len(selected) == 1, 'unknown_key')
    key = selected[0]
    public = jwk_public(key)
    require(key['x'] == passport and thumbprint(key) == keyid, 'unknown_key')
    require(('nbf' not in key or (safe_int(key['nbf']) and key['nbf'] <= now))
            and ('exp' not in key or (safe_int(key['exp']) and key['exp'] > now)), 'unknown_key')
    values = {'"@authority"': authority, '"@method"': request['method'], '"@target-uri"': uri,
              '"signature-agent";key="' + label + '"': js_string(directory)}
    values.update({'"' + name + '"': value for name, value in headers.items()})
    signature_base = '\n'.join(c + ': ' + values[c] for c in components)
    signature_base += '\n"@signature-params": ' + inner + tail
    require(ed25519.verify(public, signature_base.encode(), signature), 'bad_signature')
    require(expires > now, 'expired')
    require(options.get('seenNonce') != 'already claimed', 'replay')
    return dict(ok=True, passport=passport, issuer=issuer, keyid=keyid, signatureAgent=directory,
                nonce=params['nonce'][1:-1], expires=expires, notPermission=NOTICE,
                signatureBase=signature_base, signatureBaseUtf8Hex=signature_base.encode().hex())


def operation(options):
    # SDK helper preflight uses syntax only (spec: Currency set).
    if options.get('act') not in ACTS or type(options.get('commit')) is not bool:
        return False
    amount = options.get('amount')
    return 'amount' not in options or (isinstance(amount, dict)
                              and safe_int(amount.get('value')) and amount['value'] >= 0
                              and isinstance(amount.get('currency'), str)
                              and re.fullmatch('[A-Z]{3}', amount['currency']) is not None)


def helper(i, transport):
    o = i['helperOptions']
    require(origin(o.get('issuer')) == o.get('issuer') and bool(o.get('issuer')), 'invalid_issuer')
    token = i['request']['headers'].get('agent-token')
    try:
        _, claims, _, _ = compact(token)
    except Refusal:
        raise Refusal('invalid_token')
    require(isinstance(claims.get('mnd'), dict), 'missing_mandate')
    require(operation(o), 'invalid_request')
    try:
        _, _, audience = target(i['request']['targetUri'])
    except Refusal:
        raise Refusal('invalid_request')
    ti = dict(i, token=token, verifierOptions={'audience': audience, 'maxAgeSeconds': 300})
    try:
        verified = verify_token(ti, transport)
    except Refusal as error:
        if str(error) == 'jwks_unreachable':
            return {'decision': 'unavailable'}
        raise Refusal('invalid_token')
    mid = verified['mnd']['id']
    require(re.fullmatch(r'[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}', mid), 'missing_mandate')
    try:
        answer = transport.get(o['issuer'] + '/api/public/v1/mandates/' + mid + '/check', 'unavailable')
        require(isinstance(answer, dict) and answer.get('kind') == 'special', 'unavailable')
        if answer.get('decision') == 'inside':
            require(type(answer.get('clause')) is int and answer['clause'] >= 0
                    and isinstance(answer.get('remaining'), dict), 'unavailable')
        elif answer.get('decision') == 'outside':
            require(isinstance(answer.get('reason'), str), 'unavailable')
        else:
            require(answer.get('decision') in ('revoked', 'expired', 'stopped'), 'unavailable')
        return answer
    except Refusal:
        return {'decision': 'unavailable'}


def route_error(status, code):
    return {'status': status, 'body': {'error': {'code': code}, 'apiVersion': 'v1', 'notPermission': NOTICE}}


def route(i):
    # Spec: Fixture adapters defines this omitted rate-store input.
    if i['scenario'] == 'rate_limited':
        return route_error(429, 'rate_limited')
    h = i['http']
    if 'application/json' not in h['headers'].get('content-type', '').lower():
        return route_error(415, 'unsupported_media_type')
    body = h['body']
    if isinstance(body, dict) and set(body) == {'repeat', 'count'}:
        body = body['repeat'] * body['count']
    if len(body.encode()) > 32768:
        return route_error(413, 'payload_too_large')
    try:
        parsed = json.loads(body)
    except ValueError:
        return route_error(400, 'invalid_request')
    if (not isinstance(parsed, dict) or not {'request', 'act', 'commit'} <= set(parsed)
            or set(parsed) - {'request', 'act', 'amount', 'commit', 'where', 'origin'} or not operation(parsed)):
        return route_error(400, 'invalid_request')
    if 'amount' in parsed and (set(parsed['amount']) != {'value', 'currency'}
                               or parsed['amount']['currency'] not in MANDATE_CURRENCIES):
        # Open registry decision: offline runtime subset only, never full ISO conformance.
        return route_error(400, 'invalid_request')
    raise Refusal('route with live proof requires a server')


def lookup(i):
    s = i['lookupState']
    if not s['rateAllowed']:
        return route_error(429, 'rate_limited')
    if s['databaseError']:
        return route_error(503, 'verification_unavailable')
    if s['row'] is None:
        return route_error(404, 'not_found')
    raise Refusal('live credential lookup requires a server')


def units(value):
    return len(value.encode('utf-16-le', 'surrogatepass')) // 2


def matches(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def exact_object(value, keys):
    return isinstance(value, dict) and set(value) == set(keys.split())


def nonnegative(value):
    return safe_int(value) and value >= 0


def parse_service(item):
    require(exact_object(item, 'service method path'), 'mission_service')
    service, method, path = item['service'], item['method'], item['path']
    require(service in ('github', 'telegram', 'brave', 'notion', 'discord'), 'mission_service')
    if service == 'telegram':
        require(method == 'CALL' and matches(r'[A-Za-z][A-Za-z0-9_]{0,63}', path), 'mission_service')
        return
    require(method in ('GET', 'POST', 'PUT', 'PATCH', 'DELETE')
            and isinstance(path, str) and path.startswith('/'), 'mission_service')
    segments = path[1:].split('/')
    require(1 <= len(segments) <= 32, 'mission_service')
    for n, segment in enumerate(segments):
        require(segment not in ('', '.', '..') and units(segment) <= 256
                and not re.search(r'[\\%?#\x00-\x1f\x7f]', segment)
                and ('*' not in segment or segment in ('*', '**'))
                and (segment != '**' or (n == len(segments) - 1 and method == 'GET')), 'mission_service')


def parse_tool(item):
    require(isinstance(item, dict), 'mission_tool')
    kind = item.get('kind')
    if kind == 'workspace':
        require(exact_object(item, 'kind root write') and type(item['write']) is bool, 'mission_tool')
        root = item['root']
        require(isinstance(root, str) and 2 <= units(root) <= 1024 and root.startswith('/')
                and not re.search(r'[\\\x00-\x1f\x7f]', root)
                and all(p not in ('', '.', '..') for p in root[1:].split('/')), 'mission_tool')
    elif kind == 'shell':
        require(exact_object(item, 'kind class') and item['class'] in (
            'inspect', 'build', 'vcs_local', 'process', 'fs_mutate', 'container',
            'network', 'opaque', 'vcs_push', 'rm_rf'), 'mission_tool')
    elif kind == 'host':
        label = r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
        require(exact_object(item, 'kind host via') and item['via'] in ('web', 'browser', 'shell')
                and matches(label + r'(?:\.' + label + r')+', item['host']), 'mission_tool')
    elif kind == 'tool':
        require(exact_object(item, 'kind name') and matches(r'[A-Za-z0-9_.-]{1,128}', item['name']), 'mission_tool')
    else:
        require(kind == 'memory_write' and exact_object(item, 'kind'), 'mission_tool')


def normalize_mission(document):
    """Parse the spec's Mission document grammar, then canonicalize its sets.

    Currencies are checked against the pinned Stamp v1 set (docs/door-spec-v1/currencies.json).
    No defaulting, coercion or unknown-field removal is performed.
    """
    keys = set('v goal tenant agent nonce starts expires money subagents models services tools'.split())
    require(isinstance(document, dict) and set(document) - {'public'} == keys, 'mission_keys')
    d = copy.deepcopy(document)
    require(safe_int(d['v']) and d['v'] == 1, 'mission_version')
    goal = d['goal']
    js_space = '\u0009\u000a\u000b\u000c\u000d\u0020\u00a0\u1680' + ''.join(map(chr, range(0x2000, 0x200b))) + '\u2028\u2029\u202f\u205f\u3000\ufeff'
    require(isinstance(goal, str) and goal.strip(js_space) and units(goal) <= 1000
            and not re.search(r'[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]', goal), 'mission_goal')
    uuid = r'[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}'
    require(matches(uuid, d['tenant']) and matches(uuid, d['agent']), 'mission_identity')
    require(matches(r'[A-Za-z0-9_-]{16,64}', d['nonce']), 'mission_nonce')
    require(nonnegative(d['starts']) and nonnegative(d['expires'])
            and 0 < d['expires'] - d['starts'] <= 604800, 'mission_window')
    require(nonnegative(d['money']) and d['money'] <= 100000000000000, 'mission_money')
    require(nonnegative(d['subagents']) and d['subagents'] <= 100, 'mission_subagents')
    for field in ('models', 'services', 'tools'):
        require(isinstance(d[field], list) and len(d[field]) <= 200, 'mission_items')
        for item in d[field]:
            if field == 'models':
                require(exact_object(item, 'provider model')
                        and matches(r'[a-z0-9][a-z0-9_-]{0,63}', item['provider'])
                        and matches(r'[A-Za-z0-9][A-Za-z0-9._:/@-]{0,199}', item['model']), 'mission_model')
            elif field == 'services':
                parse_service(item)
            else:
                parse_tool(item)
        values = {canonical(v): v for v in d[field]}
        d[field] = [values[k] for k in sorted(values, key=lambda k: k.encode('utf-16-be', 'surrogatepass'))]
    if 'public' not in d:
        return d
    require(isinstance(d['public'], list) and len(d['public']) <= 200, 'mission_public')
    identities = set()
    for clause in d['public']:
        require(isinstance(clause, dict) and set(clause) - {'howMuch'} == {'kind', 'where', 'what', 'until'}
                and clause['kind'] == 'special' and clause['what'] in ACTS, 'mission_clause')
        where = origin(clause['where'])
        require(where is not None, 'mission_where')
        clause['where'] = where
        require(matches(r'[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3})?Z', clause['until']), 'mission_until')
        at = datetime.datetime.fromisoformat(clause['until'].replace('Z', '+00:00'))
        require(d['starts'] < at.timestamp() <= d['expires'], 'mission_until')
        clause['until'] = at.astimezone(datetime.timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')
        identity = (where, clause['what'])
        require(identity not in identities, 'mission_duplicate')
        identities.add(identity)
        if 'howMuch' in clause:
            h = clause['howMuch']
            require(isinstance(h, dict) and bool(h) and not set(h) - {'perAct', 'total', 'count', 'currency'}, 'mission_money')
            require(all(nonnegative(h[k]) for k in ('perAct', 'total', 'count') if k in h), 'mission_money')
            monetary = 'perAct' in h or 'total' in h
            require(h.get('currency') in MANDATE_CURRENCIES if monetary else 'currency' not in h, 'mission_currency')
    return d


def issue_credential(i, issuer_seed):
    d = normalize_mission(i['document'])
    # Spec: Credential serialization and commitments, explicit fixture issuance id.
    mandate_id = '33333333-3333-4333-8333-333333333333'
    public = d['public']
    private = {k: v for k, v in d.items() if k != 'public'}
    expiry = min([d['expires']] + [int(datetime.datetime.fromisoformat(c['until'].replace('Z', '+00:00')).timestamp()) for c in public])
    header = {'alg': 'EdDSA', 'typ': 'dc+sd-jwt', 'kid': i['issuerPublicKey']['kid']}
    claims = dict(iss=i['trustedIssuer'], vct='eu.vertias.passcontrol.mandate.act.1', jti=mandate_id,
                  iat=i['now'], nbf=d['starts'], exp=expiry,
                  cnf={'jwk': {'kty': 'OKP', 'crv': 'Ed25519', 'x': i['agentPublicKey']['x']}},
                  constraints=[{'type': 'eu.vertias.passcontrol.constraints.special.1', 'clauses': json.loads(canonical(public))}],
                  public_hash=digest(canonical(public)), private_hash=digest(canonical(private)))
    message = (b64u(canonical(header, sort=False).encode()) + '.' + b64u(canonical(claims, sort=False).encode())).encode()
    return message.decode() + '.' + b64u(ed25519.sign(issuer_seed, message)) + '~'


def reject_unknown_constraints(claims):
    for constraint in claims['constraints']:
        require(constraint.get('type') == 'eu.vertias.passcontrol.constraints.special.1', 'unknown_constraint')


def credential(i, issuer_seed):
    wire = i.get('credential') or issue_credential(i, issuer_seed)
    require(wire.endswith('~') and wire.count('~') == 1, 'malformed')
    h, c, sig, message = compact(wire[:-1])
    jws_header(h, 'dc+sd-jwt')
    jws_verify(h, sig, message, [i['issuerPublicKey']])
    result = {'decoded': {'header': h, 'claims': c}}
    if 'credential' not in i:
        result['credential'] = wire
    else:
        # A presented credential: decode succeeds, then this checker's own
        # door-policy evaluation MUST fail an unknown constraint type (AP2).
        try:
            reject_unknown_constraints(c)
        except Refusal as error:
            require(str(error) == 'unknown_constraint', 'claims')
            result['evaluation'] = {'ok': False, 'reason': 'unknown_constraint'}
        else:
            raise Refusal('unknown constraint probe failed to reject')
    return result


def evaluate(i, issuer_seed):
    transport = Transport(i['transportResponses'])
    try:
        return {'request': lambda: verify_request(i, transport), 'token': lambda: verify_token(i, transport),
                'helper': lambda: helper(i, transport), 'route': lambda: route(i), 'lookup': lambda: lookup(i),
                'credential': lambda: credential(i, issuer_seed)}[i['path']]()
    except Refusal as error:
        if i['path'] in ('request', 'token'):
            return {'ok': False, 'reason': str(error)}
        if i['path'] == 'helper':
            return {'decision': 'refused', 'reason': str(error)}
        raise
