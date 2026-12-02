# SPDX-License-Identifier: Apache-2.0
"""Verify one receipt's signature with an issuer key; no product imports."""
import argparse
import datetime
import json
from http.client import HTTPException
from pathlib import Path
import sys
from urllib.error import HTTPError, URLError
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

sys.dont_write_bytecode = True
import stamp

LIMITATIONS = ('Verifies the signature and the issuer\'s published key. Does not establish '
               'that the issuer was honest about what happened or that the key was not '
               'rotated maliciously. Does not re-run the mandate check. Offline --jwks '
               'trusts the supplied keys as belonging to iss; use --issuer to pin that origin.')


class NetworkError(Exception):
    """Fixed field/type diagnostics only."""


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise NetworkError('transport.redirect: unexpected response')


def fetch_jwks(issuer):
    url = issuer + '/.well-known/jwks.json'
    try:
        with build_opener(NoRedirect(), ProxyHandler({})).open(
                Request(url, headers={'Accept': 'application/json'}), timeout=10) as response:
            if response.geturl() != url or 300 <= response.status < 400:
                raise NetworkError('transport.redirect: unexpected response')
            if response.status != 200:
                raise NetworkError('jwks: unavailable response')
            raw = response.read(65537)
            if len(raw) > 65536:
                raise NetworkError('jwks: oversized string')
            return json.loads(raw.decode('utf-8'))
    except HTTPError as error:
        if 300 <= error.code < 400:
            raise NetworkError('transport.redirect: unexpected response') from None
        raise NetworkError('jwks: unavailable response') from None
    except (OSError, URLError, HTTPException, ValueError, UnicodeError):
        raise NetworkError('jwks: unavailable object') from None


def verify(token, jwks_file=None, issuer=None):
    h, c, sig, message = stamp.compact(token)
    stamp.require(h.get('alg') == 'EdDSA', 'header.alg')
    stamp.jws_header(h, 'passcontrol-receipt+jwt')
    claimed = c.get('iss')
    stamp.require(stamp.origin(claimed) == claimed and claimed is not None, 'issuer')
    stamp.require(issuer is None or issuer == claimed, 'issuer')
    if jwks_file is None:
        # The receipt names its own issuer, so only PassControl Cloud is trusted by default;
        # any other origin (including any *.vercel.app) must be pinned with --issuer.
        stamp.require(issuer == claimed or claimed == 'https://passcontrol.vertias.eu', 'issuer')
        keys = fetch_jwks(claimed)
    else:
        try:
            keys = json.loads(Path(jwks_file).read_text(encoding='utf-8'))
        except (OSError, ValueError, UnicodeError):
            raise NetworkError('jwks.file: unreadable object') from None
    stamp.require(isinstance(keys, dict) and isinstance(keys.get('keys'), list), 'jwks')
    stamp.jws_verify(h, sig, message, keys['keys'])
    # The fetched URL is built only from the exact canonical iss; redirects are refused.
    # A local JWKS has no origin metadata: its provenance is the caller's trust input.
    stamp.require(type(c.get('iat')) is int, 'iat')
    try:
        when = datetime.datetime.fromtimestamp(c['iat'], datetime.timezone.utc).isoformat().replace('+00:00', 'Z')
    except (ValueError, OverflowError, OSError):
        raise stamp.Refusal('iat') from None
    return h, c, when


def print_claims(h, c, when):
    # Values are emitted only after verification, JSON-escaped to prevent terminal controls.
    print('issuer: ' + json.dumps(c['iss'], ensure_ascii=True))
    print('kid: ' + json.dumps(h['kid'], ensure_ascii=True))
    result = c.get('res')
    if isinstance(result, dict) and 'status' in result:
        print('verdict: ' + json.dumps(result['status'], ensure_ascii=True))
    for group, fields in (('res', ('status', 'http')), ('msn', ('id', 'h', 'd')),
                          ('mnd', ('id', 'hash')), ('door', ('kind', 'act', 'clause', 'where', 'amount', 'reason', 'claimed', 'current'))):
        obj = c.get(group)
        if isinstance(obj, dict):
            for field in fields:
                if field in obj:
                    print(group + '.' + field + ': ' + json.dumps(obj[field], ensure_ascii=True))
    print('iat: ' + when)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, epilog=LIMITATIONS)
    parser.add_argument('receipt_file', metavar='RECEIPT_FILE', help='compact JWS file, or - for stdin')
    parser.add_argument('--jwks', metavar='FILE', help='offline JWKS; no network request')
    parser.add_argument('--issuer', metavar='URL', help='pin exact HTTPS issuer origin; explicitly allow this host online')
    args = parser.parse_args(argv)
    try:
        token = (sys.stdin.read(65537) if args.receipt_file == '-' else
                 Path(args.receipt_file).read_text(encoding='utf-8')).strip()
    except (OSError, UnicodeError):
        print('ERROR receipt.file: unreadable string')
        return 2
    try:
        h, c, when = verify(token, args.jwks, args.issuer)
    except stamp.Refusal as error:
        step = {'wrong_type': 'header.typ', 'unknown_key': 'header.kid',
                'bad_signature': 'signature', 'malformed': 'receipt'}.get(str(error), str(error))
        print('INVALID ' + step + ': invalid field or type')
        return 1
    except NetworkError as error:
        print('ERROR ' + str(error))
        return 2
    print('VALID signature and issuer key')
    print_claims(h, c, when)
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
