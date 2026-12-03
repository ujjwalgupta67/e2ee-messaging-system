import tempfile
import unittest
from pathlib import Path
import time

from client import ChatClient
from m3_packet import decode_packet_line
from m5_relay import RelayServer


class FakeSocket:
    def __init__(self):
        self.lines = []

    def sendall(self, line):
        self.lines.append(line)

    def shutdown(self, _how):
        pass

    def close(self):
        pass


class GUIBackendTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        secret_path = Path(self.temp.name) / "secret.bin"
        secret_path.write_bytes(bytes(range(32)))
        self.events = []
        self.client = ChatClient(
            "Alice",
            "Bob",
            str(secret_path),
            event_callback=lambda event: self.events.append(event),
        )
        self.fake = FakeSocket()
        self.client.socket.close()
        self.client.socket = self.fake

    def tearDown(self):
        self.client.close()
        self.temp.cleanup()

    def test_replay_last_packet_resends_exact_packet(self):
        packet = {
            "type": "MSG",
            "sender_id": "Alice",
            "receiver_id": "Bob",
            "session_id": "0" * 64,
            "msg_num": 1,
            "payload": "AQID",
        }
        self.client.last_sent_packet = dict(packet)
        self.client.session_id = "0" * 64
        self.client.handshake_event.set()

        self.client.replay_last_packet()

        self.assertEqual(len(self.fake.lines), 1)
        self.assertEqual(decode_packet_line(self.fake.lines[0]), packet)
        self.assertTrue(
            any(event["event"] == "demo_replay" for event in self.events)
        )

    def test_tamper_last_packet_changes_ciphertext_only(self):
        packet = {
            "type": "MSG",
            "sender_id": "Alice",
            "receiver_id": "Bob",
            "session_id": "0" * 64,
            "msg_num": 2,
            "payload": "AQID",
        }
        self.client.last_sent_packet = dict(packet)
        self.client.session_id = "0" * 64
        self.client.handshake_event.set()
        self.client.send_counter = 2

        self.client.tamper_last_packet()

        self.assertEqual(len(self.fake.lines), 1)
        tampered = decode_packet_line(self.fake.lines[0])
        self.assertEqual(tampered["msg_num"], 3)
        self.assertNotEqual(tampered["payload"], packet["payload"])
        self.assertTrue(
            any(event["event"] == "demo_tamper" for event in self.events)
        )


class RelayReuseTests(unittest.TestCase):
    def test_reusable_relay_starts_and_stops(self):
        relay = RelayServer("127.0.0.1", 0)
        thread = relay.start_in_thread()
        self.assertIsNotNone(relay._listener)
        self.assertGreater(relay.port, 0)
        relay.stop()
        thread.join(timeout=1)
        self.assertFalse(thread.is_alive())


if __name__ == "__main__":
    unittest.main()
