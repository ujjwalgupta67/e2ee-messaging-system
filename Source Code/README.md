# CSEG3040 End-to-End Encrypted Messaging System

## Overview

This repository demonstrates a small, educational one-to-one encrypted messaging
prototype. Alice and Bob establish an authenticated session, encrypt messages only
at their endpoints, and forward line-delimited JSON packets through an untrusted
TCP relay. It is designed for localhost or a private lab network, not production use.

For the one-window presentation on a machine with Tkinter, install the dependency
and run `python demo.py`. This creates a temporary secret automatically; there is
no secret file in the submitted project.

## Architecture

```text
Alice Client
     | encrypted packet
     v
TCP Relay
     | encrypted packet
     v
Bob Client
```

The relay forwards routing fields and ciphertext. It does not receive the shared
secret, directional AES keys, or plaintext.

## Security Features

- A randomly generated offline 32-byte shared secret.
- Fresh random session values for Alice and Bob.
- Role-bound HMAC-SHA256 session proofs using `hmac.compare_digest`.
- Separate 32-byte `A_TO_B` and `B_TO_A` directional keys.
- AES-256-GCM encryption with a 12-byte nonce.
- Canonical packet-header AAD and 8-byte big-endian message counters.
- Independent highest-accepted replay counters per sending direction.
- Replay state changes only after AES-GCM authentication succeeds.
- Strict JSON field, Base64, size, session, direction, and counter validation.

## Module Structure

| Module | Owner | Responsibility |
|---|---|---|
| `m1_session.py` | Ujjwal Gupta | Secrets, session values, proofs, session ID, directional keys |
| `m2_crypto.py` | Dibyansu Rana | AES-256-GCM nonce, encryption, decryption |
| `m3_packet.py` | Akshat Shrivastava | Line-delimited JSON, field validation, Base64 |
| `m4_replay.py` | Gautam Shyamnani | Accepted-counter replay protection |
| `m5_relay.py` | Sarthak Panwar | TCP forwarding relay |
| `client.py` | Integration | Terminal handshake and chat loop |
| `gui_client.py` | Presentation | Tkinter GUI over the existing `ChatClient` protocol |
| `demo.py` | Presentation | Unified one-window Alice/relay/Bob orchestration |

## Requirements

- Python 3
- `cryptography`

```powershell
python -m pip install -r requirements.txt
```

## Offline Secret Setup

Generate a fresh secret locally:

```powershell
python gen_secret.py shared_secret.bin
```

In a localhost demonstration, both terminals use the same
`shared_secret.bin`. Across machines, copy it through a trusted offline channel.
The file is ignored by Git and must not be committed or included in a submission
ZIP. Generate a new secret after receiving the project; no reusable secret is
shipped with the source.

## Running the Project

Open three terminals in the project directory.

**Terminal 1 — relay**

```powershell
python m5_relay.py
```

**Terminal 2 — Alice**

```powershell
python client.py --id Alice --peer Bob --secret shared_secret.bin
```

**Terminal 3 — Bob**

```powershell
python client.py --id Bob --peer Alice --secret shared_secret.bin
```

Wait for both terminals to print `[SECURE] session established`. Type at either
`>` prompt. Use `quit` or `exit` to close a client.

## Graphical Demo

The GUI is a presentation layer over the existing CLI client and does not contain
a separate cryptographic implementation.

Open three terminals in the project directory.

**Terminal 1 — relay**

```powershell
python m5_relay.py
```

**Terminal 2 — Alice GUI**

```powershell
python gui_client.py --id Alice --peer Bob --secret shared_secret.bin
```

**Terminal 3 — Bob GUI**

```powershell
python gui_client.py --id Bob --peer Alice --secret shared_secret.bin
```

Wait until both windows show `Secure Session Established`. Send messages with
the Send button or Enter key. The chat area displays plaintext only after
authenticated AES-GCM decryption.

The Security Status panel shows the active algorithms and authoritative
send/accepted counters. The Security Events area reports real session,
cryptographic, replay, and authentication actions. No secret or derived key is
displayed.

After one message has been sent, Replay Last Packet resends the exact encrypted
packet. The receiver should report replay rejection. Tamper Last Packet creates
a copy with modified ciphertext; the receiver should report AES-GCM
authentication failure and leave replay state unchanged.

## Presentation Mode

The unified presentation mode starts the existing TCP relay and two real
`ChatClient` endpoint instances automatically:

```powershell
python demo.py
```

The one-window interface provides Alice and Bob chat panels, a relay monitor,
security counters, and real replay/tampering controls. It does not bypass
sockets or combine the cryptographic endpoints. The actual architecture remains:

```text
Alice ChatClient <---TCP--->
    TCP Relay
<---TCP--- Bob ChatClient
```

Presentation mode creates a fresh temporary secret by default and deletes its
file when the window closes. Supply `--secret PATH` only when you specifically
need an existing secret. If the relay port
`127.0.0.1:9000` is occupied, the window reports a startup error instead of
silently changing the demonstration port.

## AI-Assisted Development

AI assistance was used for code suggestions and refinement, GUI integration,
debugging, tests, and documentation. The submitted code was reviewed against the
design and checked with the automated test suite. The team remains responsible
for explaining and demonstrating the implementation during evaluation.

## Running Tests

Run the complete unit, protocol, integration, and regression suite:

```powershell
python -m unittest discover -v
```

Run the separate classroom demonstrations:

```powershell
python course_demos.py
```

## Replay Protection

Each receiving direction begins at counter `0`. A counter is pre-checked to ensure
it is higher than the last accepted value. It is committed only after
`m2_crypto.decrypt_message()` returns successfully. A duplicate, lower counter,
changed header, changed ciphertext, or forged higher counter cannot advance state.
Out-of-order delivery is intentionally rejected.

## Negative/Security Tests

The tests cover wrong secrets, altered proofs, normal/Unicode/empty text,
tampered ciphertext, tampered tags, tampered headers, duplicate packets, lower
counters, forged higher counters, earlier-session packets, malformed JSON,
oversized packets, and relay visibility.

## Course Demonstrations

`course_demos.py` contains Caesar/Vigenere substitutions, columnar transposition,
ECB versus GCM, small-number Diffie-Hellman, and SHA-256 versus HMAC. These are
classroom demonstrations only and never protect live chat traffic.

## Limitations

- Educational prototype; not production deployment.
- One-to-one chat only.
- Manual/offline shared-secret distribution.
- No forward secrecy or key rotation.
- No public-key authentication, group chat, or offline queue.
- Routing identity, packet size, and timing remain visible.
- A hostile relay may drop, delay, copy, reorder, or modify packets.
- Out-of-order and lower messages are intentionally rejected.
