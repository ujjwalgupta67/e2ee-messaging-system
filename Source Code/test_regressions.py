"""Regression checks for TCP framing and concurrent AES-GCM counters."""

import secrets
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from client import ChatClient
from gen_secret import save_shared_secret
from interfaces import MAX_PACKET_BYTES
from m3_packet import PacketLineFramer, encode_base64, encode_packet, decode_packet_line


def packet(payload_bytes: int, counter: int) -> bytes:
    return encode_packet({
        "type": "MSG", "sender_id": "Alice", "receiver_id": "Bob",
        "session_id": "0" * 64, "msg_num": counter,
        "payload": encode_base64(b"x" * payload_bytes),
    })


class FramingTests(unittest.TestCase):
    def test_multiple_valid_lines_near_limit_are_preserved(self):
        lines = [packet(2100, 1), packet(48800, 2), packet(2100, 3)]
        self.assertTrue(all(len(line) <= MAX_PACKET_BYTES for line in lines))
        stream = b"".join(lines)
        framer = PacketLineFramer()
        received = []
        rejected = 0
        for offset in range(0, len(stream), 4096):
            found, count = framer.feed(stream[offset : offset + 4096])
            received.extend(found)
            rejected += count
        self.assertEqual(received, lines)
        self.assertEqual(rejected, 0)

    def test_oversized_line_is_discarded_and_next_line_survives(self):
        valid = packet(5, 4)
        stream = b"x" * (MAX_PACKET_BYTES + 10) + b"\n" + valid
        framer = PacketLineFramer()
        received = []
        rejected = 0
        for offset in range(0, len(stream), 4096):
            found, count = framer.feed(stream[offset : offset + 4096])
            received.extend(found)
            rejected += count
        self.assertEqual(received, [valid])
        self.assertEqual(rejected, 1)


class CounterTests(unittest.TestCase):
    def test_concurrent_sends_use_distinct_counters(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            secret = Path(temp_dir) / "secret.bin"
            secret.write_bytes(secrets.token_bytes(32))
            client = ChatClient("Alice", "Bob", str(secret))
            sent = []
            client.session_id = "0" * 64
            client.keys = {"A_TO_B": secrets.token_bytes(32)}
            client.handshake_event.set()
            client._send_packet = lambda value: sent.append(encode_packet(value))
            try:
                threads = [threading.Thread(target=client.send_text, args=(str(i),)) for i in range(40)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                counters = [decode_packet_line(line)["msg_num"] for line in sent]
                self.assertEqual(sorted(counters), list(range(1, 41)))
            finally:
                client.close()


class SecretPackagingTests(unittest.TestCase):
    def test_generated_secret_is_private(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            path = Path(temp_dir) / "shared_secret.bin"
            save_shared_secret(path)
            self.assertEqual(len(path.read_bytes()), 32)
            if os.name == "posix":
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)

    def test_default_demo_uses_temporary_secret(self):
        import demo

        paths = []

        class FakeRoot:
            def mainloop(self):
                self.was_started = True

        def check_demo(_root, path, _host, _port):
            paths.append(Path(path))
            self.assertEqual(len(Path(path).read_bytes()), 32)

        with patch.object(sys, "argv", ["demo.py"]), \
             patch.object(demo.tk, "Tk", return_value=FakeRoot()), \
             patch.object(demo, "PresentationDemo", side_effect=check_demo):
            self.assertEqual(demo.main(), 0)
        self.assertEqual(len(paths), 1)
        self.assertFalse(paths[0].exists())


if __name__ == "__main__":
    unittest.main()
