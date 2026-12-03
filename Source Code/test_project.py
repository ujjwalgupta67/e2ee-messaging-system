import secrets
import unittest

from cryptography.exceptions import InvalidTag

from interfaces import A_TO_B, canonical_header_aad
from m1_session import (
    build_session_proof,
    derive_directional_keys,
    derive_session_id,
)
from m2_crypto import decrypt_message, encrypt_message
from m3_packet import (
    decode_packet_line,
    encode_base64,
    encode_packet,
)
from m4_replay import ReplayProtection


class ProjectTests(unittest.TestCase):
    def setUp(self):
        self.secret = secrets.token_bytes(32)
        self.nonce_a = secrets.token_bytes(32)
        self.nonce_b = secrets.token_bytes(32)
        self.session_id = derive_session_id(self.nonce_a, self.nonce_b)
        self.keys = derive_directional_keys(self.secret, self.session_id)

    def test_wrong_secret_proof(self):
        proof = build_session_proof(
            self.secret, "A", "Alice", "Bob", self.nonce_a, self.nonce_b
        )
        wrong = build_session_proof(
            secrets.token_bytes(32), "A", "Alice", "Bob",
            self.nonce_a, self.nonce_b,
        )
        self.assertNotEqual(proof, wrong)

    def test_normal_unicode_empty_and_tamper(self):
        header = canonical_header_aad(
            "MSG", "Alice", "Bob", self.session_id, 1
        )
        for text in ("Normal text", "नमस्ते", ""):
            ciphertext = encrypt_message(
                self.keys[A_TO_B], A_TO_B, header, 1, text.encode("utf-8")
            )
            plaintext = decrypt_message(
                self.keys[A_TO_B], A_TO_B, header, 1, ciphertext
            )
            self.assertEqual(plaintext.decode("utf-8"), text)

        tampered = bytearray(ciphertext)
        tampered[-1] ^= 1
        with self.assertRaises(ValueError):
            decrypt_message(
                self.keys[A_TO_B], A_TO_B, header, 1, bytes(tampered)
            )

    def test_replay_rejects_duplicate(self):
        replay = ReplayProtection()
        self.assertTrue(replay.validate_counter(A_TO_B, 1))
        replay.commit_counter(A_TO_B, 1)
        self.assertFalse(replay.validate_counter(A_TO_B, 1))

    def test_packet_and_malformed_input(self):
        packet = {
            "type": "MSG",
            "sender_id": "Alice",
            "receiver_id": "Bob",
            "session_id": self.session_id,
            "msg_num": 1,
            "payload": encode_base64(b"ciphertext"),
        }
        line = encode_packet(packet)
        self.assertEqual(decode_packet_line(line), packet)
        with self.assertRaises(ValueError):
            decode_packet_line(b'{"type":"MSG"}\n')
        with self.assertRaises(ValueError):
            decode_packet_line(b"x" * 65536)


if __name__ == "__main__":
    unittest.main()
