"""Shared constants and packet definitions for the CSEG3040 chat prototype."""

from typing import Dict, FrozenSet

SHARED_SECRET_BYTES = 32
NONCE_BYTES = 12
MAX_PACKET_BYTES = 65_536

SESSION_PROOF_LABEL = b"CSEG3040:SESSION_PROOF:v1"
SESSION_ID_LABEL = b"CSEG3040:SESSION_ID:v1"
A_TO_B_LABEL = b"CSEG3040:A_TO_B_KEY:v1"
B_TO_A_LABEL = b"CSEG3040:B_TO_A_KEY:v1"

A_TO_B = "A_TO_B"
B_TO_A = "B_TO_A"

ROLE_A = "A"
ROLE_B = "B"
VALID_ROLES = frozenset((ROLE_A, ROLE_B))

SESSION_VALUE_BYTES = 32
SESSION_ID_HEX_BYTES = 64
MAX_ID_BYTES = 64
MAX_PROOF_BYTES = 32


def _schema(required: tuple[str, ...], optional: tuple[str, ...] = ()) -> Dict[str, object]:
    return {
        "required": frozenset(required),
        "optional": frozenset(optional),
        "fields": frozenset(required) | frozenset(optional),
    }


# HELLO carries each role's fresh session value. PROOF carries a 32-byte HMAC proof.
# MSG carries Base64 ciphertext; the AES-GCM tag is included in ciphertext.
# ERROR carries a short machine-readable reason and no secret material.
HELLO = _schema(
    ("type", "sender_id", "receiver_id", "session_nonce"),
)
PROOF = _schema(
    ("type", "sender_id", "receiver_id", "session_nonce", "proof"),
)
MSG = _schema(
    ("type", "sender_id", "receiver_id", "session_id", "msg_num", "payload"),
)
ERROR = _schema(
    ("type", "sender_id", "receiver_id", "reason"),
    ("session_id",),
)

PACKET_SCHEMAS: Dict[str, Dict[str, object]] = {
    "HELLO": HELLO,
    "PROOF": PROOF,
    "MSG": MSG,
    "ERROR": ERROR,
}

SUPPORTED_PACKET_TYPES: FrozenSet[str] = frozenset(PACKET_SCHEMAS)


def canonical_header_aad(
    packet_type: str,
    sender_id: str,
    receiver_id: str,
    session_id: str,
    msg_num: int,
) -> bytes:
    """Return a fixed, unambiguous byte header for AES-GCM additional data."""
    fields = (packet_type, sender_id, receiver_id, session_id)
    if not isinstance(msg_num, int) or isinstance(msg_num, bool):
        raise TypeError("msg_num must be an integer")
    if msg_num < 0 or msg_num >= 2**64:
        raise ValueError("msg_num must be in [0, 2**64)")
    parts = []
    for value in fields:
        if not isinstance(value, str):
            raise TypeError("header string fields must be strings")
        encoded = value.encode("utf-8")
        parts.append(len(encoded).to_bytes(4, "big"))
        parts.append(encoded)
    parts.append(msg_num.to_bytes(8, "big"))
    return b"\x00".join((b"CSEG3040-HEADER-v1", *parts))
