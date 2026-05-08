"""
RSA Encryption — implemented from scratch.
Used for encrypting USER PROFILE FIELDS (username, email, phone, etc.)

Key size: 2048-bit
Padding:  OAEP-like (XOR mask with SHA-256)
"""

import os
import struct
from .sha256 import sha256

# ── Maths helpers ──────────────────────────────────────────────────────────────

def _modinv(a, m):
    """Extended Euclidean Algorithm: returns a^-1 mod m."""
    g, x, _ = _egcd(a, m)
    if g != 1:
        raise ValueError("Modular inverse does not exist")
    return x % m


def _egcd(a, b):
    if a == 0:
        return b, 0, 1
    g, x, y = _egcd(b % a, a)
    return g, y - (b // a) * x, x


def _mod_exp(base, exp, mod):
    """Fast modular exponentiation (square-and-multiply)."""
    result = 1
    base %= mod
    while exp > 0:
        if exp & 1:
            result = result * base % mod
        exp >>= 1
        base = base * base % mod
    return result


def _miller_rabin(n, rounds=20):
    """Miller-Rabin primality test."""
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False

    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2

    # Deterministic witnesses for n < 3,317,044,064,679,887,385,961,981
    witnesses = [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]
    for a in witnesses:
        if a >= n:
            continue
        x = _mod_exp(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(r - 1):
            x = _mod_exp(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits):
    """Generate a random prime of exactly `bits` bits."""
    while True:
        n = int.from_bytes(os.urandom(bits // 8), 'big')
        # Set the top two bits and bottom bit (odd, full-size)
        n |= (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _miller_rabin(n):
            return n


# ── OAEP-like Padding ──────────────────────────────────────────────────────────

def _mgf1(seed: bytes, length: int) -> bytes:
    """Mask Generation Function 1 using SHA-256."""
    out = b''
    counter = 0
    while len(out) < length:
        C = struct.pack('>I', counter)
        out += sha256(seed + C)
        counter += 1
    return out[:length]


HASH_LEN = 32   # SHA-256 output length
LABEL_HASH = sha256(b'')   # hash of empty label


def _oaep_encode(msg: bytes, mod_bytes: int) -> bytes:
    """OAEP encode message for RSA encryption."""
    k = mod_bytes
    m_len = len(msg)
    if m_len > k - 2 * HASH_LEN - 2:
        raise ValueError("Message too long for RSA key size")

    ps = b'\x00' * (k - m_len - 2 * HASH_LEN - 2)
    db = LABEL_HASH + ps + b'\x01' + msg
    seed = os.urandom(HASH_LEN)
    db_mask = _mgf1(seed, k - HASH_LEN - 1)
    masked_db = bytes(a ^ b for a, b in zip(db, db_mask))
    seed_mask = _mgf1(masked_db, HASH_LEN)
    masked_seed = bytes(a ^ b for a, b in zip(seed, seed_mask))
    return b'\x00' + masked_seed + masked_db


def _oaep_decode(em: bytes) -> bytes:
    """OAEP decode."""
    if em[0] != 0:
        raise ValueError("OAEP decoding error")
    masked_seed = em[1:1 + HASH_LEN]
    masked_db = em[1 + HASH_LEN:]
    seed_mask = _mgf1(masked_db, HASH_LEN)
    seed = bytes(a ^ b for a, b in zip(masked_seed, seed_mask))
    db_mask = _mgf1(seed, len(masked_db))
    db = bytes(a ^ b for a, b in zip(masked_db, db_mask))

    if db[:HASH_LEN] != LABEL_HASH:
        raise ValueError("OAEP label hash mismatch")

    idx = HASH_LEN
    while idx < len(db) and db[idx] == 0:
        idx += 1
    if idx >= len(db) or db[idx] != 1:
        raise ValueError("OAEP padding error")
    return db[idx + 1:]


# ── Key Generation ──────────────────────────────────────────────────────────────

def generate_keypair(bits=2048):
    """
    Generate RSA key pair.
    Returns: (public_key, private_key)
      public_key  = (e, n)
      private_key = (d, n)
    """
    half = bits // 2
    e = 65537

    while True:
        p = _random_prime(half)
        q = _random_prime(half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if phi % e != 0:
            try:
                d = _modinv(e, phi)
                break
            except ValueError:
                continue

    return (e, n), (d, n)


# ── Encrypt / Decrypt ──────────────────────────────────────────────────────────

def encrypt(plaintext: bytes, public_key: tuple) -> bytes:
    """
    Encrypt plaintext bytes with RSA-OAEP.
    Handles arbitrary-length messages by splitting into blocks.
    """
    e, n = public_key
    mod_bytes = (n.bit_length() + 7) // 8
    max_chunk = mod_bytes - 2 * HASH_LEN - 2

    ciphertext_blocks = []
    for i in range(0, len(plaintext), max_chunk):
        chunk = plaintext[i:i + max_chunk]
        em = _oaep_encode(chunk, mod_bytes)
        m_int = int.from_bytes(em, 'big')
        c_int = _mod_exp(m_int, e, n)
        c_bytes = c_int.to_bytes(mod_bytes, 'big')
        ciphertext_blocks.append(c_bytes)

    # Prepend number of blocks (4 bytes) for decryption
    num_blocks = len(ciphertext_blocks)
    result = struct.pack('>I', num_blocks)
    for block in ciphertext_blocks:
        result += block
    return result


def decrypt(ciphertext: bytes, private_key: tuple) -> bytes:
    """Decrypt RSA-OAEP ciphertext."""
    d, n = private_key
    mod_bytes = (n.bit_length() + 7) // 8

    num_blocks = struct.unpack('>I', ciphertext[:4])[0]
    offset = 4
    plaintext = b''

    for _ in range(num_blocks):
        c_bytes = ciphertext[offset:offset + mod_bytes]
        offset += mod_bytes
        c_int = int.from_bytes(c_bytes, 'big')
        m_int = _mod_exp(c_int, d, n)
        em = m_int.to_bytes(mod_bytes, 'big')
        plaintext += _oaep_decode(em)

    return plaintext


# ── Serialization helpers ──────────────────────────────────────────────────────

def serialize_public_key(pub: tuple) -> str:
    """Serialize (e, n) as hex string 'e:n'."""
    e, n = pub
    return f"{hex(e)}:{hex(n)}"


def deserialize_public_key(s: str) -> tuple:
    parts = s.split(':', 1)
    return (int(parts[0], 16), int(parts[1], 16))


def serialize_private_key(priv: tuple) -> str:
    d, n = priv
    return f"{hex(d)}:{hex(n)}"


def deserialize_private_key(s: str) -> tuple:
    parts = s.split(':', 1)
    return (int(parts[0], 16), int(parts[1], 16))
