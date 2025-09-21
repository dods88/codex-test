"""Cryptographic helpers for the anonymous voting system."""
from __future__ import annotations

from dataclasses import dataclass
import math
import secrets
from typing import Tuple

PUBLIC_EXPONENT = 65537


@dataclass(frozen=True)
class RSAPublicKey:
    """Minimal representation of an RSA public key."""

    n: int
    e: int


@dataclass(frozen=True)
class RSAPrivateKey:
    """Minimal representation of an RSA private key."""

    n: int
    d: int
    e: int

    def public_key(self) -> RSAPublicKey:
        return RSAPublicKey(n=self.n, e=self.e)


def _is_probable_prime(candidate: int, rounds: int = 12) -> bool:
    """Use the Miller–Rabin test to determine primality."""

    if candidate in (2, 3):
        return True
    if candidate <= 1 or candidate % 2 == 0:
        return False

    # write candidate-1 as 2^r * d with d odd
    d = candidate - 1
    r = 0
    while d % 2 == 0:
        d //= 2
        r += 1

    for _ in range(rounds):
        a = secrets.randbelow(candidate - 3) + 2
        x = pow(a, d, candidate)
        if x in (1, candidate - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, candidate)
            if x == candidate - 1:
                break
        else:
            return False
    return True


def _generate_prime(bits: int) -> int:
    """Generate a probable prime of ``bits`` size."""

    while True:
        candidate = secrets.randbits(bits)
        candidate |= (1 << (bits - 1)) | 1  # ensure MSB and odd
        if math.gcd(candidate - 1, PUBLIC_EXPONENT) != 1:
            continue
        if _is_probable_prime(candidate):
            return candidate


def generate_rsa_keypair(key_size: int = 2048) -> RSAPrivateKey:
    """Generate an RSA key pair suitable for blind signatures."""

    if key_size < 1024 or key_size % 2:
        raise ValueError("key_size must be an even number of at least 1024 bits")

    half = key_size // 2
    p = _generate_prime(half)
    q = _generate_prime(half)
    while p == q:
        q = _generate_prime(half)

    n = p * q
    phi = (p - 1) * (q - 1)
    d = pow(PUBLIC_EXPONENT, -1, phi)
    return RSAPrivateKey(n=n, d=d, e=PUBLIC_EXPONENT)


def random_token(num_bytes: int = 32) -> bytes:
    """Return a cryptographically strong random token."""

    return secrets.token_bytes(num_bytes)


def token_to_int(token: bytes) -> int:
    """Convert a token into its integer representation."""

    return int.from_bytes(token, byteorder="big", signed=False)


def _coprime_random(modulus: int) -> int:
    """Return a random integer that is coprime with ``modulus``."""

    while True:
        candidate = secrets.randbelow(modulus - 2) + 2  # avoid 0 and 1
        if math.gcd(candidate, modulus) == 1:
            return candidate


def blind_token(token: bytes, public_key: RSAPublicKey) -> Tuple[int, int]:
    """Blind ``token`` using the RSA ``public_key``.

    Returns a tuple of (blinded_token, blinding_factor).
    """

    message = token_to_int(token)
    if message >= public_key.n:
        raise ValueError("Token value is too large for the RSA modulus")

    blinding_factor = _coprime_random(public_key.n)
    blinded = (message * pow(blinding_factor, public_key.e, public_key.n)) % public_key.n
    return blinded, blinding_factor


def sign_blinded(blinded_token: int, private_key: RSAPrivateKey) -> int:
    """Sign a blinded token using the RSA private key."""

    return pow(blinded_token, private_key.d, private_key.n)


def unblind_signature(blinded_signature: int, blinding_factor: int, public_key: RSAPublicKey) -> int:
    """Remove the blinding factor from a blinded signature."""

    inverse = pow(blinding_factor, -1, public_key.n)
    return (blinded_signature * inverse) % public_key.n


def verify_signature(token: bytes, signature: int, public_key: RSAPublicKey) -> bool:
    """Verify that ``signature`` is a valid RSA signature for ``token``."""

    message = token_to_int(token)
    recovered = pow(signature, public_key.e, public_key.n)
    return recovered == message


def signature_to_str(signature: int) -> str:
    """Serialize a signature as a base-10 string."""

    return str(signature)


def signature_from_str(signature: str) -> int:
    """Deserialize a signature from its base-10 string form."""

    return int(signature)
