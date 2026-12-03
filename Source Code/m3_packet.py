"""M3: strict line-delimited JSON packets and Base64 payload handling."""

import base64
import binascii
import json
from typing import Dict, Optional, Tuple

from interfaces import (
    MAX_ID_BYTES,
    MAX_PACKET_BYTES,
    PACKET_SCHEMAS,
    SUPPORTED_PACKET_TYPES,
)


class PacketLineFramer:
    """Split a TCP byte stream into size-limited, newline-terminated packets."""

    def __init__(self) -> None:
        self.buffer = bytearray()
        self.discarding_oversized = False

    def feed(self, chunk: bytes) -> tuple[list[bytes], int]:
        if self.discarding_oversized:
            newline = chunk.find(b"\n")
            if newline < 0:
                return [], 0
            chunk = chunk[newline + 1 :]
            self.discarding_oversized = False

        self.buffer.extend(chunk)
        lines: list[bytes] = []
        oversized = 0
        while True:
            newline = self.buffer.find(b"\n")
            if newline < 0:
                break
            line = bytes(self.buffer[: newline + 1])
            del self.buffer[: newline + 1]
            if len(line) > MAX_PACKET_BYTES:
                oversized += 1
            else:
                lines.append(line)

        if len(self.buffer) > MAX_PACKET_BYTES:
            self.buffer.clear()
            self.discarding_oversized = True
            oversized += 1
        return lines, oversized


def encode_packet(packet: Dict[str, object]) -> bytes:
    if not isinstance(packet, dict):
        raise TypeError("packet must be a dictionary")
    validate_packet(packet)
    encoded = json.dumps(
        packet, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")
    if len(encoded) + 1 > MAX_PACKET_BYTES:
        raise ValueError("packet exceeds MAX_PACKET_BYTES")
    return encoded + b"\n"


def decode_packet_line(line: bytes) -> Dict[str, object]:
    if not isinstance(line, bytes):
        raise TypeError("packet line must be bytes")
    if len(line) > MAX_PACKET_BYTES:
        raise ValueError("packet exceeds MAX_PACKET_BYTES")
    if not line or line[-1:] != b"\n":
        raise ValueError("packet must be one newline-terminated line")

    raw = line[:-1]
    if b"\n" in raw or b"\r" in raw:
        raise ValueError("packet must not contain embedded newline characters")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("packet is not valid UTF-8") from exc

    def reject_duplicate_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("packet contains a duplicate JSON field")
            result[key] = value
        return result

    try:
        packet = json.loads(text, object_pairs_hook=reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ValueError("packet is not valid JSON") from exc
    validate_packet(packet)
    return packet


decode_packet = decode_packet_line


def validate_packet(packet: object) -> Dict[str, object]:
    if not isinstance(packet, dict):
        raise ValueError("packet must be a JSON object")

    packet_type = packet.get("type")
    if not isinstance(packet_type, str) or packet_type not in SUPPORTED_PACKET_TYPES:
        raise ValueError("unsupported or missing packet type")

    schema = PACKET_SCHEMAS[packet_type]
    required = set(schema["required"])
    allowed = set(schema["fields"])
    keys = set(packet)
    missing = required - keys
    extra = keys - allowed
    if missing:
        raise ValueError("packet is missing required fields")
    if extra:
        raise ValueError("packet contains unknown fields")

    for field in ("sender_id", "receiver_id"):
        value = packet[field]
        if not isinstance(value, str):
            raise ValueError(f"{field} must be a string")
        if not value or len(value.encode("utf-8")) > MAX_ID_BYTES:
            raise ValueError(f"{field} length is invalid")

    if packet_type in ("HELLO", "PROOF"):
        nonce = packet["session_nonce"]
        if not isinstance(nonce, str):
            raise ValueError("session_nonce must be a Base64 string")
        nonce_bytes = decode_base64(nonce)
        if len(nonce_bytes) != 32:
            raise ValueError("session_nonce must decode to 32 bytes")
    if packet_type == "PROOF":
        proof = packet["proof"]
        if not isinstance(proof, str):
            raise ValueError("proof must be a Base64 string")
        proof_bytes = decode_base64(proof)
        if len(proof_bytes) != 32:
            raise ValueError("proof must decode to 32 bytes")
    if packet_type == "MSG":
        session_id = packet["session_id"]
        msg_num = packet["msg_num"]
        payload = packet["payload"]
        if not isinstance(session_id, str) or len(session_id) != 64:
            raise ValueError("session_id must be 64 hexadecimal characters")
        try:
            bytes.fromhex(session_id)
        except ValueError as exc:
            raise ValueError("session_id must be hexadecimal") from exc
        if not isinstance(msg_num, int) or isinstance(msg_num, bool):
            raise ValueError("msg_num must be an integer")
        if msg_num <= 0 or msg_num >= 2**64:
            raise ValueError("msg_num is outside the valid counter range")
        if not isinstance(payload, str):
            raise ValueError("payload must be a Base64 string")
        decode_base64(payload)
    if packet_type == "ERROR":
        reason = packet["reason"]
        if not isinstance(reason, str) or len(reason) > 128:
            raise ValueError("reason must be a short string")
        if "session_id" in packet:
            session_id = packet["session_id"]
            if not isinstance(session_id, str) or len(session_id) != 64:
                raise ValueError("session_id must be 64 hexadecimal characters")
    return packet


def encode_base64(data: bytes) -> str:
    if not isinstance(data, bytes):
        raise TypeError("Base64 input must be bytes")
    return base64.b64encode(data).decode("ascii")


def decode_base64(value: str) -> bytes:
    if not isinstance(value, str):
        raise TypeError("Base64 value must be a string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("invalid Base64 payload") from exc
