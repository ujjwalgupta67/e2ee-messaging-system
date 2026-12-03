# Copilot Instructions for CSEG3040 PBL 1

## Project scope
- Implement the live protocol as a Python 3 command-line application using the `cryptography` library. Tkinter GUIs may call the same `ChatClient` protocol for presentation.
- The live chat path must use AES-256-GCM and HMAC-SHA256. Keep exactly the five-module structure:
  `m1_session.py`, `m2_crypto.py`, `m3_packet.py`, `m4_replay.py`, and `m5_relay.py`.
- Do not add or use `asyncio`, databases, web frameworks, public-key cryptography, or an extra cryptographic library in the live chat path.
- Unit III public-key and classical-cipher material may be a separate classroom/demo exercise only. It must never protect a live chat packet.
- Keep code compatible with standard-library networking and JSON; TCP, `socket`, `json`, `base64`, `secrets`, `hmac`, and `hashlib` are allowed.

## Cryptographic rules
- Shared secrets must be exactly 32 bytes. Never print or log raw shared-secret bytes or derived AES keys.
- Use fresh random session values for every session. The shared secret is exchanged only offline.
- Use separate fixed HMAC domain-separation labels for session proofs, session IDs, `A_TO_B`, and `B_TO_A`.
- Session proofs must be role-bound and include fixed role labels, client identities, and both fresh session values.
- Every proof comparison must use `hmac.compare_digest()`. Do not use `==`, `!=`, or direct byte slicing for proof verification.
- Directional AES keys must be 32 bytes derived with labelled HMAC-SHA256 operations.
- Message AES-GCM nonce format is exactly 12 bytes: a fixed 4-byte direction prefix plus an 8-byte big-endian counter.
- Counters start at 1 and must reject values `<= 0` and `>= 2**64`.
- Build canonical header AAD for `type`, `sender_id`, `receiver_id`, `session_id`, and `msg_num` in that fixed order.
- AES-GCM authentication must cover the header AAD. No plaintext, nonce, tag, or replay state should be accepted before tag verification succeeds.

## Replay and packet rules
- Track one highest accepted counter for each sending direction, beginning at 0.
- A counter is acceptable only when it is higher than the last accepted counter.
- Commit or raise the accepted replay counter only after `m2_crypto.decrypt_message()`/AES-GCM tag verification succeeds.
- Never update replay state in the encryption, packet-decoding, or counter-validation path before successful authenticated decryption.
- Reject packets from another session and reject malformed or oversized packets without crashing.
- Enforce `MAX_PACKET_BYTES` for line-delimited JSON. Validate JSON field types and lengths; do not rely on truthy Python values.
- Relay code must see only routing fields and ciphertext and must never receive shared secrets or derived keys.

## Testing and output
- Add focused `unittest` or simple test scripts for correct setup, wrong secret, modified proof, normal/Unicode/empty text, changed ciphertext/header/tag, replay, old session, malformed JSON, and oversize input.
- Normal trace output may show roles, IDs, packet types, counters, and success/failure. It must not expose secrets or AES keys.
- Authentication failures should produce a concise error and cleanly stop or continue without plaintext display.
