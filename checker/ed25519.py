"""RFC 8032 §§5.1.2–5.1.7 Ed25519; test tooling, not constant-time key handling.

The fallback uses extended Edwards coordinates and the strict (uncofactored)
verification equation allowed by §5.1.7. No ZIP-215 decoding is used.
"""
import hashlib
import os

P = 2**255 - 19
L = 2**252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, P - 2, P) % P
IDENTITY = (0, 1, 1, 0)


def add(a, b):
    x, y, z, t = a
    u, v, w, s = b
    aa = (y - x) * (v - u) % P
    bb = (y + x) * (v + u) % P
    cc = 2 * D * t * s % P
    dd = 2 * z * w % P
    e, f, g, h = bb - aa, dd - cc, dd + cc, bb + aa
    return e * f % P, g * h % P, f * g % P, e * h % P


def mul(n, point):
    result = IDENTITY
    while n:
        if n & 1:
            result = add(result, point)
        point = add(point, point)
        n >>= 1
    return result


def encode(point):
    x, y, z, _ = point
    inv = pow(z, P - 2, P)
    x, y = x * inv % P, y * inv % P
    return (y | ((x & 1) << 255)).to_bytes(32, 'little')


def decode(data):
    if len(data) != 32:
        raise ValueError('point must be 32 bytes')
    n = int.from_bytes(data, 'little')
    y, sign = n & (2**255 - 1), n >> 255
    if y >= P:
        raise ValueError('noncanonical point')
    xx = (y * y - 1) * pow(D * y * y + 1, P - 2, P) % P
    x = pow(xx, (P + 3) // 8, P)
    if x * x % P != xx:
        x = x * pow(2, (P - 1) // 4, P) % P
    if x * x % P != xx or (x == 0 and sign):
        raise ValueError('invalid point')
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


BASE = decode(bytes.fromhex('58' + '66' * 31))


def eligible(public):
    try:
        return encode(mul(8, decode(public))) != encode(IDENTITY)
    except ValueError:
        return False


def expanded(seed):
    if len(seed) != 32:
        raise ValueError('seed must be 32 bytes')
    digest = hashlib.sha512(seed).digest()
    scalar = (int.from_bytes(digest[:32], 'little') & (2**254 - 8)) | 2**254
    return scalar, digest[32:]


def pure_public(seed):
    return encode(mul(expanded(seed)[0], BASE))


def pure_sign(seed, message):
    scalar, prefix = expanded(seed)
    public = pure_public(seed)
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), 'little') % L
    rr = encode(mul(r, BASE))
    k = int.from_bytes(hashlib.sha512(rr + public + message).digest(), 'little') % L
    return rr + ((r + k * scalar) % L).to_bytes(32, 'little')


def pure_verify(public, message, signature):
    try:
        if len(signature) != 64 or not eligible(public):
            return False
        a, r = decode(public), decode(signature[:32])
        s = int.from_bytes(signature[32:], 'little')
        if s >= L:
            return False
        k = int.from_bytes(hashlib.sha512(signature[:32] + public + message).digest(), 'little') % L
        return encode(mul(s, BASE)) == encode(add(r, mul(k, a)))
    except ValueError:
        return False


BACKEND = 'pure Python RFC 8032 (cryptography unavailable or explicitly disabled)'
public_key, sign, verify = pure_public, pure_sign, pure_verify
if not os.environ.get('STAMP_PURE_PYTHON'):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
        from cryptography.exceptions import InvalidSignature
    except ImportError:
        pass
    else:
        BACKEND = 'cryptography Ed25519 with strict RFC 8032 validation'

        def public_key(seed):
            return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        def sign(seed, message):
            return Ed25519PrivateKey.from_private_bytes(seed).sign(message)

        def verify(public, message, signature):
            # Keep decoding and small-order behavior identical across backends.
            if not pure_verify(public, message, signature):
                return False
            try:
                Ed25519PublicKey.from_public_bytes(public).verify(signature, message)
                return True
            except (ValueError, InvalidSignature):
                return False
