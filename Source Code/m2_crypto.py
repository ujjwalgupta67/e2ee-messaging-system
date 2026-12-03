"""M2: AES-256-GCM nonce construction and authenticated encryption."""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from interfaces import A_TO_B, B_TO_A, NONCE_BYTES

DIRECTION_PREFIXES = {
    A_TO_B: b"A2B!",
    B_TO_A: b"B2A!",
}


def build_nonce(direction: str, counter: int) -> bytes:
    if direction not in DIRECTION_PREFIXES:
        raise ValueError("direction must be A_TO_B or B_TO_A")
    if not isinstance(counter, int) or isinstance(counter, bool):
        raise TypeError("counter must be an integer")
    if counter <= 0:
        raise ValueError("counter must be greater than 0")
    if counter >= 2**64:
        raise ValueError("counter must be less than 2**64")
    nonce = DIRECTION_PREFIXES[direction] + counter.to_bytes(8, "big")
    if len(nonce) != NONCE_BYTES:
        raise AssertionError("nonce construction produced the wrong length")
    return nonce


def encrypt_message(
    key: bytes,
    direction: str,
    header_aad: bytes,
    counter: int,
    plaintext: bytes,
) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    if not isinstance(header_aad, bytes) or not isinstance(plaintext, bytes):
        raise TypeError("AAD and plaintext must be bytes")
    nonce = build_nonce(direction, counter)
    return AESGCM(key).encrypt(nonce, plaintext, header_aad)


def decrypt_message(
    key: bytes,
    direction: str,
    header_aad: bytes,
    counter: int,
    ciphertext: bytes,
) -> bytes:
    if len(key) != 32:
        raise ValueError("AES-256 key must be exactly 32 bytes")
    if not isinstance(header_aad, bytes) or not isinstance(ciphertext, bytes):
        raise TypeError("AAD and ciphertext must be bytes")
    nonce = build_nonce(direction, counter)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header_aad)
    except InvalidTag as exc:
        raise ValueError("AES-GCM authentication failed") from exc


# Descriptive aliases for integration code.
seal = encrypt_message
seal_message = encrypt_message
open_message = decrypt_message
