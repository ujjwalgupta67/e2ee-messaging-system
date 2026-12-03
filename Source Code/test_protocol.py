"""Automated CSEG3040 protocol tests with a final pass/fail report table."""

import io
import sys
import unittest

import secrets
from cryptography.exceptions import InvalidTag

from interfaces import (
    A_TO_B,
    B_TO_A,
    MAX_PACKET_BYTES,
    canonical_header_aad,
)
from m1_session import (
    build_session_proof,
    derive_directional_keys,
    derive_session_id,
    verify_session_proof,
)
from m2_crypto import decrypt_message, encrypt_message
from m3_packet import (
    decode_base64,
    decode_packet_line,
    encode_base64,
    encode_packet,
)
from m4_replay import ReplayProtection
from m5_relay import RelayServer


class ProtocolTest(unittest.TestCase):
    def setUp(self):
        self.secret = secrets.token_bytes(32)
        self.nonce_a = secrets.token_bytes(32)
        self.nonce_b = secrets.token_bytes(32)
        self.session_id = derive_session_id(self.nonce_a, self.nonce_b)
        self.keys = derive_directional_keys(self.secret, self.session_id)

    def make_header(self, counter=1, session_id=None, sender="Alice", receiver="Bob"):
        return canonical_header_aad(
            "MSG",
            sender,
            receiver,
            session_id or self.session_id,
            counter,
        )

    def encrypt_packet(self, text, counter=1, session_id=None):
        sid = session_id or self.session_id
        header = canonical_header_aad("MSG", "Alice", "Bob", sid, counter)
        ciphertext = encrypt_message(
            self.keys[A_TO_B],
            A_TO_B,
            header,
            counter,
            text.encode("utf-8"),
        )
        packet = {
            "type": "MSG",
            "sender_id": "Alice",
            "receiver_id": "Bob",
            "session_id": sid,
            "msg_num": counter,
            "payload": encode_base64(ciphertext),
        }
        return packet, header, ciphertext

    def test_1_correct_setup(self):
        keys_again = derive_directional_keys(self.secret, self.session_id)
        self.assertEqual(self.keys[A_TO_B], keys_again[A_TO_B])
        self.assertEqual(self.keys[B_TO_A], keys_again[B_TO_A])
        self.assertEqual(len(self.keys[A_TO_B]), 32)
        self.assertEqual(len(self.keys[B_TO_A]), 32)
        proof_a = build_session_proof(
            self.secret, "A", "Alice", "Bob", self.nonce_a, self.nonce_b
        )
        proof_b = build_session_proof(
            self.secret, "B", "Alice", "Bob", self.nonce_a, self.nonce_b
        )
        self.assertTrue(
            verify_session_proof(
                self.secret, proof_a, "A", "Alice", "Bob",
                self.nonce_a, self.nonce_b,
            )
        )
        self.assertTrue(
            verify_session_proof(
                self.secret, proof_b, "B", "Alice", "Bob",
                self.nonce_a, self.nonce_b,
            )
        )

    def test_2_wrong_secret_stops_session(self):
        proof = build_session_proof(
            secrets.token_bytes(32), "B", "Alice", "Bob",
            self.nonce_a, self.nonce_b,
        )
        established = verify_session_proof(
            self.secret, proof, "B", "Alice", "Bob",
            self.nonce_a, self.nonce_b,
        )
        self.assertFalse(established)

    def test_3_altered_or_old_session_proof_stops_handshake(self):
        proof = build_session_proof(
            self.secret, "B", "Alice", "Bob", self.nonce_a, self.nonce_b
        )
        altered = bytearray(proof)
        altered[-1] ^= 1
        self.assertFalse(
            verify_session_proof(
                self.secret, bytes(altered), "B", "Alice", "Bob",
                self.nonce_a, self.nonce_b,
            )
        )

        old_nonce_a = secrets.token_bytes(32)
        old_nonce_b = secrets.token_bytes(32)
        old_proof = build_session_proof(
            self.secret, "B", "Alice", "Bob", old_nonce_a, old_nonce_b
        )
        self.assertFalse(
            verify_session_proof(
                self.secret, old_proof, "B", "Alice", "Bob",
                self.nonce_a, self.nonce_b,
            )
        )

    def test_4_normal_unicode_empty_round_trip(self):
        replay = ReplayProtection()
        for counter, text in enumerate(("Normal text", "नमस्ते नमस्कार", ""), start=1):
            packet, header, ciphertext = self.encrypt_packet(text, counter)
            line = encode_packet(packet)
            decoded = decode_packet_line(line)
            self.assertEqual(decoded, packet)
            self.assertTrue(replay.validate_counter(A_TO_B, counter))
            plaintext = decrypt_message(
                self.keys[A_TO_B],
                A_TO_B,
                header,
                counter,
                decode_base64(decoded["payload"]),
            )
            replay.commit_counter(A_TO_B, counter)
            self.assertEqual(plaintext.decode("utf-8"), text)

    def test_5_tampered_ciphertext_tag_and_header_no_plaintext_or_replay_change(self):
        replay = ReplayProtection()
        replay.commit_counter(A_TO_B, 1)
        before = replay.get_last_accepted(A_TO_B)

        packet, header, ciphertext = self.encrypt_packet("protected", 2)

        ciphertext_tampered = bytearray(ciphertext)
        ciphertext_tampered[0] ^= 1
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, header, 2,
                bytes(ciphertext_tampered),
            )
        self.assertEqual(replay.get_last_accepted(A_TO_B), before)

        tag_tampered = bytearray(ciphertext)
        tag_tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, header, 2,
                bytes(tag_tampered),
            )
        self.assertEqual(replay.get_last_accepted(A_TO_B), before)

        wrong_header = canonical_header_aad(
            "MSG", "Alice", "Bob", self.session_id, 3
        )
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, wrong_header, 2, ciphertext
            )
        self.assertEqual(replay.get_last_accepted(A_TO_B), before)

    def test_6_duplicate_packet_rejected_counter_unchanged(self):
        replay = ReplayProtection()
        replay.commit_counter(A_TO_B, 2)
        before = replay.snapshot()
        self.assertFalse(replay.validate_counter(A_TO_B, 2))
        self.assertEqual(replay.snapshot(), before)

    def test_7_lower_message_number_rejected_counter_unchanged(self):
        replay = ReplayProtection()
        replay.commit_counter(A_TO_B, 5)
        before = replay.snapshot()
        self.assertFalse(replay.validate_counter(A_TO_B, 4))
        self.assertEqual(replay.snapshot(), before)

    def test_8_forged_higher_number_fails_aad_no_replay_advance(self):
        replay = ReplayProtection()
        replay.commit_counter(A_TO_B, 5)
        packet, _header, ciphertext = self.encrypt_packet("forged", 5)

        forged_header = canonical_header_aad(
            "MSG", "Alice", "Bob", self.session_id, 6
        )
        before = replay.snapshot()
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, forged_header, 6, ciphertext
            )
        self.assertTrue(replay.validate_counter(A_TO_B, 6))
        self.assertEqual(replay.snapshot(), before)

    def test_9_packet_from_earlier_session_rejected(self):
        old_nonce_a = secrets.token_bytes(32)
        old_nonce_b = secrets.token_bytes(32)
        old_session = derive_session_id(old_nonce_a, old_nonce_b)
        old_keys = derive_directional_keys(self.secret, old_session)
        packet, header, ciphertext = self.encrypt_packet(
            "old", 1, session_id=old_session
        )

        current_header = self.make_header(1)
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, current_header, 1, ciphertext
            )
        self.assertNotEqual(packet["session_id"], self.session_id)
        self.assertNotEqual(old_keys[A_TO_B], self.keys[A_TO_B])

    def test_10_malformed_and_oversized_json_rejected_cleanly(self):
        malformed = (
            b'{"type":"MSG","sender_id":"Alice"\n',
            b'{"type":"MSG","type":"ERROR"}\n',
            b"\xff\n",
        )
        for line in malformed:
            with self.assertRaises(ValueError):
                decode_packet_line(line)

        oversized = b"x" * (MAX_PACKET_BYTES + 1)
        with self.assertRaises(ValueError):
            decode_packet_line(oversized)

    def test_11_relay_visibility(self):
        relay = RelayServer()
        packet, _header, ciphertext = self.encrypt_packet("never expose plaintext")
        allowed = {
            "type", "sender_id", "receiver_id",
            "session_id", "msg_num", "payload",
        }
        self.assertEqual(set(packet), allowed)
        self.assertIn("payload", packet)
        self.assertNotIn("shared_secret", vars(relay))
        self.assertNotIn("aes_key", vars(relay))
        self.assertNotIn("keys", vars(relay))
        relay_text = repr(vars(relay))
        self.assertNotIn(self.secret.hex(), relay_text)
        self.assertNotIn("never expose plaintext", relay_text)
        self.assertNotIn("never expose plaintext", packet["payload"])
        self.assertIsInstance(decode_base64(packet["payload"]), bytes)


CASES = (
    ("1", "Correct setup", "test_1_correct_setup"),
    ("2", "Wrong secret", "test_2_wrong_secret_stops_session"),
    ("3", "Altered or old session proof", "test_3_altered_or_old_session_proof_stops_handshake"),
    ("4", "Normal / Unicode / empty text", "test_4_normal_unicode_empty_round_trip"),
    ("5", "Tampered ciphertext / tag / header", "test_5_tampered_ciphertext_tag_and_header_no_plaintext_or_replay_change"),
    ("6", "Duplicate packet", "test_6_duplicate_packet_rejected_counter_unchanged"),
    ("7", "Lower message number", "test_7_lower_message_number_rejected_counter_unchanged"),
    ("8", "Forged higher message number", "test_8_forged_higher_number_fails_aad_no_replay_advance"),
    ("9", "Earlier-session packet", "test_9_packet_from_earlier_session_rejected"),
    ("10", "Malformed / oversized JSON", "test_10_malformed_and_oversized_json_rejected_cleanly"),
    ("11", "Relay visibility", "test_11_relay_visibility"),
)


class ReportResult(unittest.TextTestResult):
    def __init__(self, stream, descriptions, verbosity):
        super().__init__(stream, descriptions, verbosity)
        self.case_results = {}

    def addSuccess(self, test):
        super().addSuccess(test)
        self.case_results[test._testMethodName] = "PASS"

    def addFailure(self, test, err):
        super().addFailure(test, err)
        self.case_results[test._testMethodName] = "FAIL"

    def addError(self, test, err):
        super().addError(test, err)
        self.case_results[test._testMethodName] = "ERROR"


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ProtocolTest)
    stream = io.StringIO()
    result = unittest.TextTestRunner(
        stream=stream,
        verbosity=2,
        resultclass=ReportResult,
    ).run(suite)

    print(stream.getvalue())
    print("=" * 78)
    print("CSEG3040 Protocol Test Report")
    print("=" * 78)
    print(f"{'Case':<6}{'Test':<38}{'Result':<8}")
    print("-" * 78)
    for number, name, method_name in CASES:
        status = result.case_results.get(method_name, "NOT RUN")
        print(f"{number:<6}{name:<38}{status:<8}")
    print("-" * 78)
    print(
        f"Summary: {result.testsRun} tests, "
        f"{len(result.failures)} failures, "
        f"{len(result.errors)} errors"
    )
    print("=" * 78)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
