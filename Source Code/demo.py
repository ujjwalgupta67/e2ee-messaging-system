"""Unified Tkinter presentation mode using real TCP relay and ChatClient endpoints."""

import argparse
import queue
import threading
import tkinter as tk
from pathlib import Path
from tempfile import TemporaryDirectory
from tkinter import messagebox, ttk

from client import HOST, PORT, ChatClient
from gen_secret import save_shared_secret
from interfaces import A_TO_B, B_TO_A
from m5_relay import RelayServer


class PresentationDemo:
    def __init__(
        self,
        root: tk.Tk,
        secret_path: str,
        host: str,
        port: int,
    ) -> None:
        self.root = root
        self.secret_path = secret_path
        self.host = host
        self.port = port
        self.events = queue.Queue()
        self.closed = False
        self.relay = None
        self.alice = None
        self.bob = None

        root.title("E2EE Secure Messaging System - Presentation Mode")
        root.geometry("1100x760")
        root.minsize(920, 620)

        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("Segoe UI", 12, "bold"))
        style.configure("Status.TLabel", font=("Segoe UI", 10))

        outer = ttk.Frame(root, padding=10)
        outer.pack(fill="both", expand=True)

        status = ttk.LabelFrame(outer, text="System Status", padding=8)
        status.pack(fill="x")
        self.relay_status = ttk.Label(
            status, text="Relay: Starting...", style="Status.TLabel"
        )
        self.relay_status.pack(side="left", padx=(0, 24))
        self.session_status = ttk.Label(
            status,
            text="Session: Establishing...",
            style="Status.TLabel",
        )
        self.session_status.pack(side="left")

        endpoints = ttk.Frame(outer)
        endpoints.pack(fill="both", expand=True, pady=8)

        self.alice_chat = self._endpoint_panel(
            endpoints, "ALICE", "Alice", "Bob"
        )
        self.bob_chat = self._endpoint_panel(
            endpoints, "BOB", "Bob", "Alice"
        )

        monitors = ttk.Frame(outer)
        monitors.pack(fill="both", expand=False)

        relay_box = ttk.LabelFrame(monitors, text="Relay Monitor", padding=8)
        relay_box.pack(side="left", fill="both", expand=True, padx=(0, 6))
        self.relay_text = self._text_box(relay_box, height=8)

        security_box = ttk.LabelFrame(
            monitors, text="Security Monitor", padding=8
        )
        security_box.pack(side="right", fill="both", expand=True)
        self.security_label = ttk.Label(
            security_box,
            text=(
                "Encryption: AES-256-GCM\n"
                "Session Authentication: HMAC-SHA256\n"
                "Replay Protection: Active\n"
                "Session: Not Established"
            ),
            style="Status.TLabel",
            justify="left",
        )
        self.security_label.pack(anchor="w")

        controls = ttk.LabelFrame(
            outer,
            text="Security Demonstration",
            padding=6,
        )
        controls.pack(fill="x", pady=(6, 0))
        self.replay_alice = ttk.Button(
            controls,
            text="Replay Alice's Last Packet",
            command=lambda: self._replay("Alice"),
        )
        self.replay_alice.pack(side="left", padx=(0, 6))
        self.replay_alice.state(["disabled"])
        self.tamper_alice = ttk.Button(
            controls,
            text="Tamper Alice's Last Packet",
            command=lambda: self._tamper("Alice"),
        )
        self.tamper_alice.pack(side="left", padx=(0, 6))
        self.tamper_alice.state(["disabled"])
        self.replay_bob = ttk.Button(
            controls,
            text="Replay Bob's Last Packet",
            command=lambda: self._replay("Bob"),
        )
        self.replay_bob.pack(side="left", padx=(0, 6))
        self.replay_bob.state(["disabled"])
        self.tamper_bob = ttk.Button(
            controls,
            text="Tamper Bob's Last Packet",
            command=lambda: self._tamper("Bob"),
        )
        self.tamper_bob.pack(side="left")
        self.tamper_bob.state(["disabled"])

        events_box = ttk.LabelFrame(outer, text="Security Events", padding=8)
        events_box.pack(fill="x", pady=(6, 0))
        self.events_text = self._text_box(events_box, height=6)

        root.protocol("WM_DELETE_WINDOW", self.close)
        threading.Thread(target=self._start_all, daemon=True).start()
        root.after(50, self._poll_events)
        root.after(100, self._refresh_security)

    def _endpoint_panel(self, parent, title, client_id, peer_id):
        frame = ttk.LabelFrame(parent, text=title, padding=8)
        frame.pack(side="left", fill="both", expand=True, padx=(0, 6))

        status = ttk.Label(
            frame,
            text="Session: Establishing...",
            style="Status.TLabel",
        )
        status.pack(anchor="w")
        chat = self._text_box(frame, height=12)
        entry = ttk.Entry(frame, font=("Segoe UI", 10))
        entry.pack(fill="x", pady=(6, 0))
        button = ttk.Button(
            frame,
            text="Send",
        )
        button.pack(anchor="e", pady=(6, 0))
        button.state(["disabled"])
        panel = {
            "frame": frame,
            "status": status,
            "chat": chat,
            "entry": entry,
            "button": button,
            "client_id": client_id,
            "peer_id": peer_id,
        }
        button.configure(command=lambda: self._send(panel))
        entry.bind("<Return>", lambda _event: self._send(panel))
        return panel

    def _text_box(self, parent, height):
        scrollbar = ttk.Scrollbar(parent)
        scrollbar.pack(side="right", fill="y")
        text = tk.Text(
            parent,
            height=height,
            wrap="word",
            yscrollcommand=scrollbar.set,
            font=("Consolas", 9),
            state="disabled",
        )
        scrollbar.configure(command=text.yview)
        text.pack(fill="both", expand=True)
        return text

    def _append(self, text_widget, message):
        text_widget.configure(state="normal")
        text_widget.insert("end", message + "\n")
        text_widget.see("end")
        text_widget.configure(state="disabled")

    def _chat_append(self, panel, sender, message):
        self._append(panel["chat"], f"{sender}: {message}")

    def _start_all(self):
        try:
            self.relay = RelayServer(
                self.host,
                self.port,
                event_callback=self.events.put,
            )
            self.relay.start_in_thread()
        except OSError as exc:
            self.events.put(
                {
                    "event": "relay_error",
                    "message": f"Relay could not start: {exc}",
                }
            )
            return
        except ValueError as exc:
            self.events.put(
                {
                    "event": "relay_error",
                    "message": f"Relay setup failed: {exc}",
                }
            )
            return

        self.events.put(
            {
                "event": "relay_running",
                "message": f"Relay running on {self.host}:{self.port}",
            }
        )
        try:
            self.alice = ChatClient(
                "Alice",
                "Bob",
                self.secret_path,
                self.host,
                self.port,
                event_callback=self.events.put,
            )
            self.bob = ChatClient(
                "Bob",
                "Alice",
                self.secret_path,
                self.host,
                self.port,
                event_callback=self.events.put,
            )
        except (OSError, ValueError) as exc:
            self.events.put(
                {
                    "event": "setup_error",
                    "message": f"Endpoint setup failed: {exc}",
                }
            )
            return

        try:
            threading.Thread(target=self.alice.connect, daemon=True).start()
            threading.Thread(target=self.bob.connect, daemon=True).start()
        except OSError as exc:
            self.events.put(
                {
                    "event": "relay_error",
                    "message": f"Endpoint connection failed: {exc}",
                }
            )

    def _send(self, panel):
        client = self.alice if panel["client_id"] == "Alice" else self.bob
        if client is None:
            return
        text = panel["entry"].get()
        try:
            client.send_text(text)
        except (RuntimeError, OverflowError, ValueError) as exc:
            self.events.put(
                {"event": "security_alert", "message": str(exc)}
            )
            return
        self._chat_append(panel, panel["client_id"], text)
        panel["entry"].delete(0, "end")

    def _replay(self, client_id):
        client = self.alice if client_id == "Alice" else self.bob
        if client is None:
            return
        try:
            client.replay_last_packet()
        except (RuntimeError, ValueError) as exc:
            self.events.put(
                {"event": "security_alert", "message": str(exc)}
            )

    def _tamper(self, client_id):
        client = self.alice if client_id == "Alice" else self.bob
        if client is None:
            return
        try:
            client.tamper_last_packet()
        except (RuntimeError, ValueError) as exc:
            self.events.put(
                {"event": "security_alert", "message": str(exc)}
            )

    def _refresh_security(self):
        if self.closed:
            return
        if self.alice is not None and self.bob is not None:
            alice_last_from_bob = self.alice.replay.get_last_accepted(B_TO_A)
            bob_last_from_alice = self.bob.replay.get_last_accepted(A_TO_B)
            authenticated = (
                "Authenticated"
                if self.alice.handshake_event.is_set()
                and self.bob.handshake_event.is_set()
                else "Not Established"
            )
            self.security_label.configure(
                text=(
                    "Encryption: AES-256-GCM\n"
                    "Session Authentication: HMAC-SHA256\n"
                    "Replay Protection: Active\n"
                    f"Session: {authenticated}\n"
                    f"Alice \u2192 Bob Send Counter: {self.alice.send_counter}\n"
                    f"Bob Last Accepted: {bob_last_from_alice}\n"
                    f"Bob \u2192 Alice Send Counter: {self.bob.send_counter}\n"
                    f"Alice Last Accepted: {alice_last_from_bob}"
                )
            )
        self.root.after(100, self._refresh_security)

    def _poll_events(self):
        if self.closed:
            return
        try:
            while True:
                item = self.events.get_nowait()
                event = item["event"]
                message = item["message"]

                if event == "relay_running":
                    self.relay_status.configure(
                        text=f"Relay: Running - {self.host}:{self.port}"
                    )
                    self._append(self.events_text, f"[RELAY] {message}")
                elif event == "relay_error":
                    self.relay_status.configure(text="Relay: Disconnected")
                    self._append(self.events_text, f"[SECURITY ALERT] {message}")
                    messagebox.showerror("Relay Startup Failed", message)
                elif event == "setup_error":
                    self._append(self.events_text, f"[SECURITY ALERT] {message}")
                    messagebox.showerror("Setup Failed", message)
                elif event == "relay_connected":
                    self._append(self.events_text, "[SESSION] Relay connected")
                elif event == "relay_packet":
                    packet = item.get("packet")
                    packet_type = packet.get("type") if isinstance(packet, dict) else "?"
                    msg_num = packet.get("msg_num") if isinstance(packet, dict) else "-"
                    payload = packet.get("payload") if isinstance(packet, dict) else None
                    if isinstance(payload, str):
                        preview = payload[:16]
                        self._append(
                            self.relay_text,
                            f"{message} | {packet_type} | counter={msg_num} | ciphertext={preview}...",
                        )
                    else:
                        self._append(
                            self.relay_text,
                            f"{message} | {packet_type}",
                        )
                elif event == "session_established":
                    if not self._both_sessions_established():
                        continue
                    self.session_status.configure(
                        text="Session: Authenticated"
                    )
                    self.alice_chat["status"].configure(
                        text="Secure Session \u2713"
                    )
                    self.bob_chat["status"].configure(
                        text="Secure Session \u2713"
                    )
                    self.alice_chat["button"].state(["!disabled"])
                    self.bob_chat["button"].state(["!disabled"])
                    self._append(
                        self.events_text,
                        "[SECURE] Session authenticated",
                    )
                elif event == "session_auth_failed":
                    self.session_status.configure(
                        text="Session: Authentication Failed"
                    )
                    for button in (
                        self.replay_alice,
                        self.tamper_alice,
                        self.replay_bob,
                        self.tamper_bob,
                    ):
                        button.state(["disabled"])
                    self._append(
                        self.events_text,
                        f"[SECURITY ALERT] {message}",
                    )
                elif event == "message_encrypted":
                    self._append(self.events_text, f"[CRYPTO] {message}")
                    client_id = item.get("client_id", "Alice")
                    button = (
                        self.replay_alice
                        if client_id == "Alice"
                        else self.replay_bob
                    )
                    tamper = (
                        self.tamper_alice
                        if client_id == "Alice"
                        else self.tamper_bob
                    )
                    button.state(["!disabled"])
                    tamper.state(["!disabled"])
                elif event == "message_received":
                    receiver_id = item.get("client_id")
                    sender_id = item.get("peer_id")
                    if receiver_id == "Alice":
                        panel = self.alice_chat
                    elif receiver_id == "Bob":
                        panel = self.bob_chat
                    else:
                        panel = None
                    if panel is not None:
                        self._chat_append(panel, sender_id or "Peer", message)
                    self._append(
                        self.events_text,
                        "[CRYPTO] Authenticated message successfully decrypted",
                    )
                elif event == "replay_accepted":
                    self._append(
                        self.events_text,
                        f"[REPLAY] Counter accepted: {message}",
                    )
                elif event == "replay_rejected":
                    self._append(
                        self.events_text,
                        f"[REPLAY] \u26a0 REPLAY ATTACK DETECTED - {message}",
                    )
                elif event == "authentication_failed":
                    self._append(
                        self.events_text,
                        f"[SECURITY ALERT] \u26a0 AUTHENTICATION FAILED - {message}",
                    )
                elif event == "demo_replay":
                    self._append(
                        self.events_text,
                        f"[DEMO] Replay packet sent through relay - {message}",
                    )
                elif event == "demo_tamper":
                    self._append(
                        self.events_text,
                        f"[DEMO] Tampered packet sent through relay - {message}",
                    )
                elif event == "malformed_packet":
                    self._append(
                        self.events_text,
                        f"[SECURITY ALERT] {message}",
                    )
                elif event == "security_alert":
                    self._append(
                        self.events_text,
                        f"[SECURITY ALERT] {message}",
                    )
                elif event == "relay_disconnected":
                    self.relay_status.configure(text="Relay: Disconnected")
                    for button in (
                        self.replay_alice,
                        self.tamper_alice,
                        self.replay_bob,
                        self.tamper_bob,
                    ):
                        button.state(["disabled"])
                    self.alice_chat["button"].state(["disabled"])
                    self.bob_chat["button"].state(["disabled"])
                    self._append(
                        self.events_text,
                        f"[SECURITY ALERT] {message}",
                    )
        except queue.Empty:
            pass
        self.root.after(50, self._poll_events)

    def _both_sessions_established(self):
        return (
            self.alice is not None
            and self.bob is not None
            and self.alice.handshake_event.is_set()
            and self.bob.handshake_event.is_set()
        )

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.alice is not None:
            self.alice.close()
        if self.bob is not None:
            self.bob.close()
        if self.relay is not None:
            self.relay.stop()
        self.root.destroy()


def parse_args():
    parser = argparse.ArgumentParser(
        description="Unified E2EE secure messaging presentation demo"
    )
    parser.add_argument("--secret", help="optional existing 32-byte secret file")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    return parser.parse_args()


def main():
    args = parse_args()
    if args.secret is not None and not Path(args.secret).is_file():
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror(
            "Shared Secret Missing",
            "The supplied secret file was not found.",
        )
        root.destroy()
        return 1

    with TemporaryDirectory(prefix="e2ee-demo-") as temp_dir:
        secret_path = args.secret
        if secret_path is None:
            secret_path = str(Path(temp_dir) / "shared_secret.bin")
            save_shared_secret(secret_path)
        root = tk.Tk()
        PresentationDemo(root, secret_path, args.host, args.port)
        root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
