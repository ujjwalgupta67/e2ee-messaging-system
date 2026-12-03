"""Terminal CLI client for the CSEG3040 end-to-end encrypted chat."""

import argparse
import queue
import socket
import sys
import threading
from typing import Dict, Optional

from interfaces import (
    A_TO_B,
    B_TO_A,
    canonical_header_aad,
)
from m1_session import (
    build_session_proof,
    derive_directional_keys,
    derive_session_id,
    generate_fresh_session_value,
    load_shared_secret,
    verify_session_proof,
)
from m2_crypto import decrypt_message, encrypt_message
from m3_packet import (
    PacketLineFramer,
    decode_base64,
    decode_packet_line,
    encode_base64,
    encode_packet,
)
from m4_replay import ReplayProtection

HOST = "127.0.0.1"
PORT = 9000


class ChatClient:
    def __init__(
        self,
        client_id: str,
        peer_id: str,
        secret_path: str,
        host: str = HOST,
        port: int = PORT,
        event_callback=None,
    ) -> None:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        self.client_id = client_id
        self.peer_id = peer_id
        self.role = "A" if client_id == "Alice" else "B"
        self.peer_role = "B" if self.role == "A" else "A"
        self.secret = load_shared_secret(secret_path)
        self.host = host
        self.port = port
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.send_lock = threading.RLock()
        self.stop_event = threading.Event()
        self.handshake_event = threading.Event()
        self.nonce_own = generate_fresh_session_value()
        self.nonce_peer: Optional[bytes] = None
        self.session_id: Optional[str] = None
        self.keys: Optional[Dict[str, bytes]] = None
        self.replay = ReplayProtection()
        self.send_counter = 0
        self.packet_framer = PacketLineFramer()
        self.event_callback = event_callback
        self.last_sent_packet: Optional[Dict[str, object]] = None

    def _emit(self, event: str, message: str) -> None:
        if self.event_callback is not None:
            try:
                self.event_callback(
                    {
                        "event": event,
                        "message": message,
                        "client_id": self.client_id,
                        "peer_id": self.peer_id,
                    }
                )
            except Exception:
                pass

    def connect(self) -> None:
        self.socket.connect((self.host, self.port))
        self._emit("relay_connected", "Relay connected")
        self._send_packet(
            {
                "type": "HELLO",
                "sender_id": self.client_id,
                "receiver_id": self.peer_id,
                "session_nonce": encode_base64(self.nonce_own),
            }
        )
        threading.Thread(target=self._receive_loop, daemon=True).start()

    def _send_packet(self, packet: Dict[str, object]) -> None:
        line = encode_packet(packet)
        with self.send_lock:
            self.socket.sendall(line)

    def _send_error(self, reason: str) -> None:
        try:
            self._send_packet(
                {
                    "type": "ERROR",
                    "sender_id": self.client_id,
                    "receiver_id": self.peer_id,
                    "reason": reason,
                }
            )
        except (OSError, ValueError):
            pass

    def _derive_ordered_session(self) -> None:
        if self.nonce_peer is None:
            return
        if self.role == "A":
            nonce_a, nonce_b = self.nonce_own, self.nonce_peer
        else:
            nonce_a, nonce_b = self.nonce_peer, self.nonce_own
        self.session_id = derive_session_id(nonce_a, nonce_b)
        self.keys = derive_directional_keys(self.secret, self.session_id)

    def _handle_hello(self, packet: Dict[str, object]) -> None:
        if self.handshake_event.is_set() or self.nonce_peer is not None:
            self._emit("security_alert", "Unexpected HELLO rejected")
            return
        if packet["sender_id"] != self.peer_id or packet["receiver_id"] != self.client_id:
            self._send_error("invalid HELLO sender")
            self._emit("security_alert", "Invalid HELLO sender")
            return
        nonce = decode_base64(packet["session_nonce"])
        if len(nonce) != 32:
            self._send_error("invalid session nonce")
            self._emit("security_alert", "Invalid session nonce")
            return
        self.nonce_peer = nonce

        proof = build_session_proof(
            self.secret,
            self.role,
            "Alice",
            "Bob",
            nonce_a=self.nonce_peer if self.role == "B" else self.nonce_own,
            nonce_b=self.nonce_own if self.role == "B" else self.nonce_peer,
        )
        self._send_packet(
            {
                "type": "PROOF",
                "sender_id": self.client_id,
                "receiver_id": self.peer_id,
                "session_nonce": encode_base64(self.nonce_own),
                "proof": encode_base64(proof),
            }
        )

    def _handle_proof(self, packet: Dict[str, object]) -> None:
        if self.handshake_event.is_set():
            self._emit("security_alert", "Unexpected PROOF rejected")
            return
        if packet["sender_id"] != self.peer_id or packet["receiver_id"] != self.client_id:
            self._send_error("invalid PROOF sender")
            self._emit("security_alert", "Invalid PROOF sender")
            return
        if self.nonce_peer is None:
            self._send_error("PROOF received before HELLO")
            self._emit("security_alert", "PROOF received before HELLO")
            return
        peer_nonce = decode_base64(packet["session_nonce"])
        if peer_nonce != self.nonce_peer:
            print("[SECURITY ALERT] modified or mismatched peer session nonce")
            self._emit("security_alert", "Modified or mismatched peer session nonce")
            self._send_error("session nonce mismatch")
            return
        nonce_a = self.nonce_peer if self.role == "B" else self.nonce_own
        nonce_b = self.nonce_own if self.role == "B" else self.nonce_peer
        received = decode_base64(packet["proof"])
        valid = verify_session_proof(
            self.secret,
            received,
            self.peer_role,
            "Alice",
            "Bob",
            nonce_a,
            nonce_b,
        )
        if not valid:
            print("[SECURITY ALERT] session proof verification failed (bad secret or tampered proof)")
            self._emit(
                "session_auth_failed",
                "Session authentication failed: bad secret or tampered proof",
            )
            self._send_error("authentication failed")
            self.stop_event.set()
            return
        self._derive_ordered_session()
        if self.session_id is None or self.keys is None:
            print("[SECURITY ALERT] failed to establish session keys")
            self._emit("security_alert", "Failed to establish session keys")
            self.stop_event.set()
            return
        print("[SECURE] session established")
        self._emit("session_established", "HMAC-SHA256 session authentication successful")
        self.handshake_event.set()

    def _handle_message(self, packet: Dict[str, object]) -> None:
        if not self.handshake_event.is_set():
            print("[SECURITY ALERT] message received before session setup")
            self._emit("security_alert", "Message received before session setup")
            return
        if packet["sender_id"] != self.peer_id or packet["receiver_id"] != self.client_id:
            print("[SECURITY ALERT] packet sender or receiver is invalid")
            self._emit("security_alert", "Packet sender or receiver is invalid")
            return
        if packet["session_id"] != self.session_id:
            print("[SECURITY ALERT] packet belongs to an older or different session")
            self._emit("security_alert", "Packet belongs to an older or different session")
            return

        msg_num = packet["msg_num"]
        incoming_direction = B_TO_A if self.role == "A" else A_TO_B
        if not self.replay.validate_counter(incoming_direction, msg_num):
            print(f"[SECURITY ALERT] replayed or lower message counter rejected: {msg_num}")
            last = self.replay.get_last_accepted(incoming_direction)
            self._emit(
                "replay_rejected",
                f"REPLAY REJECTED - counter {msg_num} is not greater than last accepted counter {last}",
            )
            return

        header_aad = (
            canonical_header_aad(
                packet["type"],
                packet["sender_id"],
                packet["receiver_id"],
                packet["session_id"],
                msg_num,
            )
        )
        ciphertext = decode_base64(packet["payload"])
        try:
            plaintext = decrypt_message(
                self.keys[incoming_direction],
                incoming_direction,
                header_aad,
                msg_num,
                ciphertext,
            )
        except (ValueError, KeyError):
            print("[SECURITY ALERT] AES-GCM authentication failed; message not displayed")
            self._emit(
                "authentication_failed",
                "AES-GCM authentication failed - replay state unchanged",
            )
            return

        self.replay.commit_counter(incoming_direction, msg_num)
        self._emit(
            "replay_accepted",
            f"Counter {msg_num} accepted",
        )
        try:
            text = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            print("[SECURITY ALERT] authenticated plaintext is not valid UTF-8")
            self._emit("security_alert", "Authenticated plaintext is not valid UTF-8")
            return
        print(f"[{self.peer_id}] {text}")
        self._emit(
            "message_received",
            text,
        )

    def _receive_loop(self) -> None:
        try:
            while not self.stop_event.is_set():
                chunk = self.socket.recv(4096)
                if not chunk:
                    break
                lines, oversized = self.packet_framer.feed(chunk)
                for _ in range(oversized):
                    print("[SECURITY ALERT] oversized packet rejected")
                    self._emit("malformed_packet", "Oversized packet rejected")

                for line in lines:
                    try:
                        packet = decode_packet_line(line)
                    except (TypeError, ValueError) as exc:
                        print(f"[SECURITY ALERT] malformed packet rejected: {exc}")
                        self._emit("malformed_packet", f"Malformed packet rejected: {exc}")
                        continue

                    packet_type = packet["type"]
                    if packet_type == "HELLO":
                        self._handle_hello(packet)
                    elif packet_type == "PROOF":
                        self._handle_proof(packet)
                    elif packet_type == "MSG":
                        self._handle_message(packet)
                    elif packet_type == "ERROR":
                        print(f"[SECURITY ALERT] peer rejected session: {packet['reason']}")
                        self._emit(
                            "session_auth_failed",
                            f"Peer rejected session: {packet['reason']}",
                        )
                        self.stop_event.set()
        except OSError:
            if not self.stop_event.is_set():
                print("[SECURITY ALERT] relay connection closed unexpectedly")
                self._emit("relay_disconnected", "Relay connection closed unexpectedly")
        finally:
            try:
                self.socket.close()
            except OSError:
                pass

    def send_text(self, text: str) -> None:
        if self.stop_event.is_set():
            raise RuntimeError("chat session is closed")
        if not self.handshake_event.is_set():
            raise RuntimeError("wait for the secure session handshake")
        if self.session_id is None or self.keys is None:
            raise RuntimeError("session keys are unavailable")

        with self.send_lock:
            outgoing_direction = A_TO_B if self.role == "A" else B_TO_A
            if self.send_counter >= 2**64 - 1:
                raise OverflowError("message counter limit reached")
            self.send_counter += 1
            msg_num = self.send_counter
            packet_type = "MSG"
            header_aad = canonical_header_aad(
                packet_type,
                self.client_id,
                self.peer_id,
                self.session_id,
                msg_num,
            )
            ciphertext = encrypt_message(
                self.keys[outgoing_direction],
                outgoing_direction,
                header_aad,
                msg_num,
                text.encode("utf-8"),
            )
            packet = {
                "type": packet_type,
                "sender_id": self.client_id,
                "receiver_id": self.peer_id,
                "session_id": self.session_id,
                "msg_num": msg_num,
                "payload": encode_base64(ciphertext),
            }
            self._send_packet(packet)
            self.last_sent_packet = dict(packet)
        self._emit(
            "message_encrypted",
            f"Message encrypted and sent - AES-256-GCM counter {msg_num}",
        )

    def replay_last_packet(self) -> None:
        if self.last_sent_packet is None:
            raise RuntimeError("no transmitted packet is available")
        if self.stop_event.is_set():
            raise RuntimeError("chat session is closed")
        if not self.handshake_event.is_set():
            raise RuntimeError("wait for the secure session handshake")
        packet = dict(self.last_sent_packet)
        if packet.get("type") != "MSG":
            raise RuntimeError("stored packet is not an encrypted message")
        if packet.get("sender_id") != self.client_id:
            raise RuntimeError("stored packet has the wrong sender")
        if packet.get("receiver_id") != self.peer_id:
            raise RuntimeError("stored packet has the wrong receiver")
        if packet.get("session_id") != self.session_id:
            raise RuntimeError("stored packet belongs to another session")
        encode_packet(packet)
        self._send_packet(packet)
        self._emit(
            "demo_replay",
            f"Replay demonstration sent for counter {self.last_sent_packet['msg_num']}",
        )

    def tamper_last_packet(self) -> None:
        if self.last_sent_packet is None:
            raise RuntimeError("no transmitted packet is available")
        if self.stop_event.is_set():
            raise RuntimeError("chat session is closed")
        if not self.handshake_event.is_set():
            raise RuntimeError("wait for the secure session handshake")
        packet = dict(self.last_sent_packet)
        if packet.get("session_id") != self.session_id:
            raise RuntimeError("stored packet belongs to another session")
        if self.send_counter >= 2**64 - 1:
            raise RuntimeError("message counter limit reached")

        # Use a higher counter so M4 accepts the counter for pre-validation,
        # allowing the real AES-GCM operation to reject the modified ciphertext.
        # Replay state is committed only after successful authentication.
        packet["msg_num"] = self.send_counter + 1
        ciphertext = bytearray(decode_base64(packet["payload"]))
        if not ciphertext:
            raise RuntimeError("packet ciphertext is unavailable")
        ciphertext[-1] ^= 1
        packet["payload"] = encode_base64(bytes(ciphertext))
        self._send_packet(packet)
        self._emit(
            "demo_tamper",
            "Tampered packet sent - AES-GCM authentication should fail",
        )

    def close(self) -> None:
        self.stop_event.set()
        self._emit("connection_closed", "Connection closed")
        try:
            self.socket.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.socket.close()
        except OSError:
            pass


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="CSEG3040 encrypted terminal chat")
    parser.add_argument("--id", choices=("Alice", "Bob"), required=True)
    parser.add_argument("--peer", choices=("Alice", "Bob"), required=True)
    parser.add_argument("--secret", required=True)
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    if args.id == args.peer:
        parser.error("--id and --peer must name different clients")
    return args


def main() -> int:
    args = parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    try:
        client = ChatClient(args.id, args.peer, args.secret, args.host, args.port)
    except (OSError, ValueError) as exc:
        print(f"[SECURITY ALERT] setup failed: {exc}")
        return 1

    try:
        client.connect()
        input_queue = queue.Queue()

        def read_input() -> None:
            try:
                while not client.stop_event.is_set():
                    line = input("> ")
                    input_queue.put(line)
            except EOFError:
                input_queue.put("exit")

        threading.Thread(target=read_input, daemon=True).start()
        while not client.stop_event.is_set():
            try:
                text = input_queue.get(timeout=0.05)
            except queue.Empty:
                continue
            if text.lower().strip() in ("quit", "exit"):
                break
            try:
                client.send_text(text)
            except RuntimeError as exc:
                print(f"[SECURITY ALERT] {exc}")
            except (OverflowError, ValueError) as exc:
                print(f"[SECURITY ALERT] send failed: {exc}")
    finally:
        client.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
