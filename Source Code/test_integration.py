"""Network integration tests for Alice -> TCP relay -> Bob."""

import tempfile
import threading
import time
import unittest
import socket
from pathlib import Path

from client import ChatClient
from interfaces import A_TO_B, B_TO_A, canonical_header_aad
from m1_session import generate_fresh_session_value
from m3_packet import decode_base64, encode_base64, encode_packet
from m5_relay import RelayServer


class NetworkIntegrationTest(unittest.TestCase):
    def setUp(self):
        self.relay = RelayServer("127.0.0.1", 0)
        self.relay_thread = threading.Thread(
            target=self.relay.start,
            daemon=True,
        )
        self.relay_thread.start()
        for _ in range(100):
            if self.relay._listener is not None:
                break
            time.sleep(0.01)
        self.port = self.relay._listener.getsockname()[1]
        self.clients = []
        self.secret_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        for client in self.clients:
            client.close()
        if self.relay._listener is not None:
            try:
                self.relay._listener.close()
            except OSError:
                pass
        self.secret_dir.cleanup()

    def write_secret(self, name="shared.bin", secret=None):
        if secret is None:
            import secrets
            secret = secrets.token_bytes(32)
        path = Path(self.secret_dir.name) / name
        path.write_bytes(secret)
        return str(path)

    def connect_pair(self, alice_secret=None, bob_secret=None):
        if alice_secret is None:
            alice_secret = Path(self.secret_dir.name) / "alice.bin"
            if not alice_secret.exists():
                import secrets
                alice_secret.write_bytes(secrets.token_bytes(32))
        if bob_secret is None:
            bob_secret = alice_secret
        alice = ChatClient(
            "Alice", "Bob", str(alice_secret),
            "127.0.0.1", self.port,
        )
        bob = ChatClient(
            "Bob", "Alice", str(bob_secret),
            "127.0.0.1", self.port,
        )
        self.clients.extend((alice, bob))
        alice.connect()
        bob.connect()
        for _ in range(100):
            if alice.handshake_event.is_set() and bob.handshake_event.is_set():
                return alice, bob
            if alice.stop_event.is_set() or bob.stop_event.is_set():
                return alice, bob
            time.sleep(0.01)
        return alice, bob

    def wait_for_counter(self, client, direction, counter):
        for _ in range(100):
            if client.replay.get_last_accepted(direction) >= counter:
                return
            time.sleep(0.01)

    def test_normal_unicode_empty_replay_and_forged_counter(self):
        alice, bob = self.connect_pair()
        self.assertTrue(alice.handshake_event.is_set())
        self.assertTrue(bob.handshake_event.is_set())

        captured = []
        original_send = alice._send_packet

        def capture(packet):
            captured.append(dict(packet))
            original_send(packet)

        alice._send_packet = capture

        alice.send_text("Hello Bob")
        alice.send_text("नमस्ते")
        alice.send_text("")
        self.wait_for_counter(bob, A_TO_B, 3)
        self.assertEqual(bob.replay.get_last_accepted(A_TO_B), 3)

        first_line = encode_packet(captured[0])
        before = bob.replay.get_last_accepted(A_TO_B)
        # Resend the first authenticated packet through the relay.
        alice.socket.sendall(first_line)
        time.sleep(0.05)
        self.assertEqual(bob.replay.get_last_accepted(A_TO_B), before)

    def test_changed_ciphertext_and_header_replay_state_unchanged(self):
        alice, bob = self.connect_pair()
        self.assertTrue(alice.handshake_event.is_set())
        alice.send_text("Authenticated")
        self.wait_for_counter(bob, A_TO_B, 1)

        packet = {
            "type": "MSG",
            "sender_id": "Alice",
            "receiver_id": "Bob",
            "session_id": bob.session_id,
            "msg_num": 99,
            "payload": "AQID",
        }
        before = bob.replay.get_last_accepted(A_TO_B)
        alice.socket.sendall(encode_packet(packet))
        time.sleep(0.05)
        self.assertEqual(bob.replay.get_last_accepted(A_TO_B), before)

    def test_wrong_secret_stops_handshake(self):
        import secrets
        secret_a = self.write_secret("alice.bin", secrets.token_bytes(32))
        secret_b = self.write_secret("bob.bin", secrets.token_bytes(32))
        alice, bob = self.connect_pair(secret_a, secret_b)
        time.sleep(0.1)
        self.assertFalse(
            alice.handshake_event.is_set()
            and bob.handshake_event.is_set()
        )

    def test_tamper_higher_counter_reaches_authentication_and_state_unchanged(self):
        alice, bob = self.connect_pair()
        self.assertTrue(alice.handshake_event.is_set())
        self.assertTrue(bob.handshake_event.is_set())

        alice.send_text("Tamper Test")
        self.wait_for_counter(bob, A_TO_B, 1)
        before = bob.replay.get_last_accepted(A_TO_B)

        alice.tamper_last_packet()
        time.sleep(0.05)

        self.assertEqual(bob.replay.get_last_accepted(A_TO_B), before)

    def test_extra_hello_cannot_change_established_session(self):
        alice, bob = self.connect_pair()
        self.assertTrue(alice.handshake_event.is_set())
        old_session = alice.session_id
        old_keys = dict(alice.keys)
        bob.socket.sendall(encode_packet({
            "type": "HELLO", "sender_id": "Bob", "receiver_id": "Alice",
            "session_nonce": encode_base64(generate_fresh_session_value()),
        }))
        time.sleep(0.05)
        self.assertEqual(alice.session_id, old_session)
        self.assertEqual(alice.keys, old_keys)
        self.assertTrue(alice.handshake_event.is_set())
        bob.send_text("session remains usable")
        self.wait_for_counter(alice, B_TO_A, 1)
        self.assertEqual(alice.replay.get_last_accepted(B_TO_A), 1)

    def test_duplicate_relay_identity_cannot_hijack_connection(self):
        alice, bob = self.connect_pair()
        self.assertTrue(alice.handshake_event.is_set())
        self.assertTrue(bob.handshake_event.is_set())
        registered_bob = self.relay._clients["Bob"]
        with socket.create_connection(("127.0.0.1", self.port)) as attacker:
            attacker.sendall(encode_packet({
                "type": "HELLO", "sender_id": "Bob", "receiver_id": "Alice",
                "session_nonce": encode_base64(generate_fresh_session_value()),
            }))
            time.sleep(0.05)
        self.assertIs(self.relay._clients["Bob"], registered_bob)
        alice.send_text("still routed to Bob")
        self.wait_for_counter(bob, A_TO_B, 1)
        self.assertEqual(bob.replay.get_last_accepted(A_TO_B), 1)


if __name__ == "__main__":
    unittest.main()
