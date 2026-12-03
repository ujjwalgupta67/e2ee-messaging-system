"""M1: shared-secret loading, session setup, proofs, and key derivation."""

import hashlib
import hmac
import secrets
from pathlib import Path
from typing import Dict

from interfaces import (
    A_TO_B,
    A_TO_B_LABEL,
    B_TO_A,
    B_TO_A_LABEL,
    ROLE_A,
    ROLE_B,
    SESSION_ID_LABEL,
    SESSION_PROOF_LABEL,
    SESSION_VALUE_BYTES,
    SHARED_SECRET_BYTES,
)


def load_shared_secret(path: str | Path) -> bytes:
    secret = Path(path).read_bytes()
    if len(secret) != SHARED_SECRET_BYTES:
        raise ValueError(
            f"shared secret must be exactly {SHARED_SECRET_BYTES} bytes"
        )
    return secret


def generate_fresh_session_value() -> bytes:
    return secrets.token_bytes(SESSION_VALUE_BYTES)


generate_session_nonce = generate_fresh_session_value


def derive_session_id(nonce_a: bytes, nonce_b: bytes) -> str:
    if not isinstance(nonce_a, bytes) or not isinstance(nonce_b, bytes):
        raise TypeError("session values must be bytes")
    if len(nonce_a) != SESSION_VALUE_BYTES or len(nonce_b) != SESSION_VALUE_BYTES:
        raise ValueError("session values must be 32 bytes")
    digest = hmac.new(SESSION_ID_LABEL, nonce_a + nonce_b, hashlib.sha256).digest()
    return digest.hex()


def build_session_proof(
    shared_secret: bytes,
    role: str,
    identity_a: str,
    identity_b: str,
    nonce_a: bytes,
    nonce_b: bytes,
) -> bytes:
    if role not in (ROLE_A, ROLE_B):
        raise ValueError("role must be 'A' or 'B'")
    if len(shared_secret) != SHARED_SECRET_BYTES:
        raise ValueError("shared secret must be exactly 32 bytes")
    if len(nonce_a) != SESSION_VALUE_BYTES or len(nonce_b) != SESSION_VALUE_BYTES:
        raise ValueError("session values must be 32 bytes")
    identity_a_bytes = identity_a.encode("utf-8")
    identity_b_bytes = identity_b.encode("utf-8")
    message = (
        SESSION_PROOF_LABEL
        + b"\x00"
        + role.encode("ascii")
        + b"\x00"
        + len(identity_a_bytes).to_bytes(4, "big")
        + identity_a_bytes
        + len(identity_b_bytes).to_bytes(4, "big")
        + identity_b_bytes
        + nonce_a
        + nonce_b
    )
    return hmac.new(shared_secret, message, hashlib.sha256).digest()


def verify_session_proof(
    shared_secret: bytes,
    received_proof: bytes,
    expected_role: str,
    identity_a: str,
    identity_b: str,
    nonce_a: bytes,
    nonce_b: bytes,
) -> bool:
    if not isinstance(received_proof, bytes):
        raise TypeError("received proof must be bytes")
    expected = build_session_proof(
        shared_secret, expected_role, identity_a, identity_b, nonce_a, nonce_b
    )
    return hmac.compare_digest(received_proof, expected)


def derive_directional_keys(
    shared_secret: bytes,
    session_id: str,
) -> Dict[str, bytes]:
    if len(shared_secret) != SHARED_SECRET_BYTES:
        raise ValueError("shared secret must be exactly 32 bytes")
    if not isinstance(session_id, str) or len(session_id) != 64:
        raise ValueError("session_id must be a 64-character hex string")
    try:
        bytes.fromhex(session_id)
    except ValueError as exc:
        raise ValueError("session_id must be hexadecimal") from exc

    context = bytes.fromhex(session_id)
    a_to_b = hmac.new(
        shared_secret, A_TO_B_LABEL + b"\x00" + context, hashlib.sha256
    ).digest()
    b_to_a = hmac.new(
        shared_secret, B_TO_A_LABEL + b"\x00" + context, hashlib.sha256
    ).digest()
    return {A_TO_B: a_to_b, B_TO_A: b_to_a}
