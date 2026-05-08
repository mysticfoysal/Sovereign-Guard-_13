"""
ECC (Elliptic Curve Cryptography) — ECIES over NIST P-256, from scratch.
Used for encrypting POST CONTENT.

Curve:  NIST P-256 (secp256r1)
Scheme: ECIES — Ephemeral ECDH + XOR stream cipher (keyed via SHA-256)
"""

import os
import struct
from .sha256 import sha256

# ── NIST P-256 Parameters ──────────────────────────────────────────────────────

P  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
A  = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC
B  = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5
N  = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551  # group order
H  = 1  # cofactor


class Point:
    """Affine point on the curve (or the point at infinity)."""
    def __init__(self, x, y):
        self.x = x
        self.y = y

    def is_infinity(self):
        return self.x is None and self.y is None

    def __eq__(self, other):
        return self.x == other.x and self.y == other.y

    def __repr__(self):
        if self.is_infinity():
            return "Point(infinity)"
        return f"Point(x={hex(self.x)}, y={hex(self.y)})"


INFINITY = Point(None, None)
G = Point(GX, GY)


# ── Point Arithmetic ──────────────────────────────────────────────────────────

def _modinv(a, m):
    """Modular inverse using Extended Euclidean Algorithm."""
    g, x, _ = _egcd(a % m, m)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def _egcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x, y = _egcd(b % a, a)
    return g, y - (b // a) * x, x


def point_add(P1: Point, P2: Point) -> Point:
    """Add two points on the P-256 curve."""
    if P1.is_infinity():
        return P2
    if P2.is_infinity():
        return P1
    if P1.x == P2.x:
        if P1.y != P2.y:
            return INFINITY   # P + (-P) = infinity
        return point_double(P1)

    lam = ((P2.y - P1.y) * _modinv(P2.x - P1.x, P)) % P
    xr = (lam * lam - P1.x - P2.x) % P
    yr = (lam * (P1.x - xr) - P1.y) % P
    return Point(xr, yr)


def point_double(P1: Point) -> Point:
    """Double a point on the P-256 curve."""
    if P1.is_infinity() or P1.y == 0:
        return INFINITY
    lam = ((3 * P1.x * P1.x + A) * _modinv(2 * P1.y, P)) % P
    xr = (lam * lam - 2 * P1.x) % P
    yr = (lam * (P1.x - xr) - P1.y) % P
    return Point(xr, yr)


def scalar_mult(k: int, P1: Point) -> Point:
    """Double-and-add scalar multiplication: returns k * P1."""
    result = INFINITY
    addend = P1
    while k:
        if k & 1:
            result = point_add(result, addend)
        addend = point_double(addend)
        k >>= 1
    return result


# ── Key Generation ────────────────────────────────────────────────────────────

def generate_keypair():
    """
    Generate ECC key pair on P-256.
    Returns: (public_key_point, private_key_int)
    """
    priv = int.from_bytes(os.urandom(32), 'big') % (N - 1) + 1
    pub = scalar_mult(priv, G)
    return pub, priv


# ── ECIES Encryption / Decryption ─────────────────────────────────────────────

def _kdf(shared_secret_point: Point) -> bytes:
    """Derive a 32-byte key from shared secret point using SHA-256."""
    coord = shared_secret_point.x.to_bytes(32, 'big')
    return sha256(coord)


def _xor_stream(key: bytes, data: bytes) -> bytes:
    """XOR-based stream cipher keyed from SHA-256."""
    out = bytearray()
    block_num = 0
    pos = 0
    keystream = b''
    for byte in data:
        if pos >= len(keystream):
            keystream = sha256(key + struct.pack('>I', block_num))
            block_num += 1
            pos = 0
        out.append(byte ^ keystream[pos])
        pos += 1
    return bytes(out)


def encrypt(plaintext: bytes, pub_key: Point) -> bytes:
    """
    ECIES Encrypt:
    1. Generate ephemeral key pair (r, R = r*G)
    2. Compute shared secret S = r * pub_key
    3. Derive encryption key K = KDF(S)
    4. Encrypt: C = XOR_stream(K, plaintext)
    5. Compute MAC tag T = HMAC-SHA256(K, R_bytes || C)
    6. Output: R_bytes (65) || T (32) || C
    """
    from .hmac_impl import hmac_sha256

    r = int.from_bytes(os.urandom(32), 'big') % (N - 1) + 1
    R = scalar_mult(r, G)
    S = scalar_mult(r, pub_key)

    K = _kdf(S)

    R_bytes = R.x.to_bytes(32, 'big') + R.y.to_bytes(32, 'big')  # 64 bytes
    C = _xor_stream(K, plaintext)
    T = hmac_sha256(K, R_bytes + C)   # 32-byte MAC

    return R_bytes + T + C


def decrypt(ciphertext: bytes, priv_key: int) -> bytes:
    """
    ECIES Decrypt:
    1. Parse R, T, C from ciphertext
    2. Compute shared secret S = priv_key * R
    3. Derive key K = KDF(S)
    4. Verify MAC T
    5. Decrypt: plaintext = XOR_stream(K, C)
    """
    from .hmac_impl import hmac_sha256, verify_hmac

    if len(ciphertext) < 64 + 32:
        raise ValueError("Ciphertext too short")

    R_bytes = ciphertext[:64]
    T = ciphertext[64:96]
    C = ciphertext[96:]

    Rx = int.from_bytes(R_bytes[:32], 'big')
    Ry = int.from_bytes(R_bytes[32:], 'big')
    R = Point(Rx, Ry)

    S = scalar_mult(priv_key, R)
    K = _kdf(S)

    if not verify_hmac(K, R_bytes + C, T):
        raise ValueError("ECIES MAC verification failed — data integrity compromised")

    return _xor_stream(K, C)


# ── Serialization ─────────────────────────────────────────────────────────────

def serialize_public_key(pub: Point) -> str:
    return f"{hex(pub.x)}:{hex(pub.y)}"


def deserialize_public_key(s: str) -> Point:
    parts = s.split(':', 1)
    return Point(int(parts[0], 16), int(parts[1], 16))


def serialize_private_key(priv: int) -> str:
    return hex(priv)


def deserialize_private_key(s: str) -> int:
    return int(s, 16)
