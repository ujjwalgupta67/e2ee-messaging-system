"""Tkinter presentation client for the CSEG3040 secure messaging prototype."""

import argparse
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import Optional

from client import HOST, PORT, ChatClient


class SecureMessagingGUI:
    def __init__(self, root: tk.Tk, client: ChatClient) -> None:
        self.root = root
        self.client = client
        self.events: queue.Queue = queue.Queue()
        self.client.event_callback = self.events.put
        self.closed = False

        root.title("E2EE Secure Messaging System")
        root.geometry("900x650")
        root.minsize(760, 560)

        style = ttk.Style(root)
        style.configure("Status.TLabel", font=("Segoe UI", 10))
        style.configure("Heading.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Send.TButton", font=("Segoe UI", 10, "bold"))

        outer = ttk.Frame(root, padding=12)
        outer.pack(fill="both", expand=True)

        identity = ttk.Label(
            outer,
            text=f"Identity: {client.client_id}    Peer: {client.peer_id}",
            style="Heading.TLabel",
        )
        identity.pack(anchor="w")

        status_frame = ttk.LabelFrame(outer, text="Connection and Session", padding=8)
        status_frame.pack(fill="x", pady=(8, 6))
        self.relay_status = ttk.Label(
            status_frame, text="Relay Status: ● Connecting...", style="Status.TLabel"
        )
        self.relay_status.grid(row=0, column=0, sticky="w", padx=(0, 24))
        self.session_status = ttk.Label(
            status_frame,
            text="Session Status: ○ Establishing Secure Session",
            style="Status.TLabel",
        )
        self.session_status.grid(row=0, column=1, sticky="w")

        chat_frame = ttk.LabelFrame(outer, text="Secure Chat", padding=8)
        chat_frame.pack(fill="both", expand=True)
        chat_scroll = ttk.Scrollbar(chat_frame)
        chat_scroll.pack(side="right", fill="y")
        self.chat = tk.Text(
            chat_frame,
            height=12,
            wrap="word",
            yscrollcommand=chat_scroll.set,
            font=("Segoe UI", 11),
            state="disabled",
        )
        chat_scroll.config(command=self.chat.yview)
        self.chat.pack(fill="both", expand=True)

        input_frame = ttk.Frame(outer)
        input_frame.pack(fill="x", pady=(6, 6))
        self.message_entry = ttk.Entry(input_frame, font=("Segoe UI", 11))
        self.message_entry.pack(side="left", fill="x", expand=True, padx=(0, 6))
        self.message_entry.bind("<Return>", lambda _event: self.send_message())
        self.send_button = ttk.Button(
            input_frame, text="Send", style="Send.TButton", command=self.send_message
        )
        self.send_button.pack(side="left")
        self.send_button.state(["disabled"])

        lower = ttk.Frame(outer)
        lower.pack(fill="both", expand=False)

        security = ttk.LabelFrame(lower, text="Security Status", padding=8)
        security.pack(side="left", fill="both", expand=True, padx=(0, 6))
        incoming = "B_TO_A" if client.role == "A" else "A_TO_B"
        outgoing = "A_TO_B" if client.role == "A" else "B_TO_A"
        self.security_text = (
            f"Encryption: AES-256-GCM\n"
            f"Session Authentication: HMAC-SHA256\n"
            f"Replay Protection: Active\n"
            f"Session: Not Established\n"
            f"Send Counter: 0\n"
            f"Last Accepted Counter: 0\n"
            f"Direction: {outgoing}\n"
        )
        self.security_label = ttk.Label(
            security,
            text=self.security_text,
            style="Status.TLabel",
            justify="left",
        )
        self.security_label.pack(anchor="w")

        demo = ttk.LabelFrame(lower, text="Security Demonstration", padding=8)
        demo.pack(side="right", fill="y")
        self.replay_button = ttk.Button(
            demo, text="Replay Last Packet", command=self.replay_last_packet
        )
        self.replay_button.pack(fill="x", pady=(0, 6))
        self.replay_button.state(["disabled"])
        self.tamper_button = ttk.Button(
            demo, text="Tamper Last Packet", command=self.tamper_last_packet
        )
        self.tamper_button.pack(fill="x")
        self.tamper_button.state(["disabled"])

        events_frame = ttk.LabelFrame(outer, text="Security Events", padding=8)
        events_frame.pack(fill="x", pady=(6, 0))
        event_scroll = ttk.Scrollbar(events_frame)
        event_scroll.pack(side="right", fill="y")
        self.events_text = tk.Text(
            events_frame,
            height=7,
            wrap="word",
            yscrollcommand=event_scroll.set,
            font=("Consolas", 9),
            state="disabled",
        )
        event_scroll.config(command=self.events_text.yview)
        self.events_text.pack(fill="x")

        root.protocol("WM_DELETE_WINDOW", self.close)
        threading.Thread(target=self._connect, daemon=True).start()
        root.after(50, self._poll_events)

    def _connect(self) -> None:
        try:
            self.client.connect()
        except (OSError, ValueError) as exc:
            self.events.put(
                {"event": "relay_disconnected", "message": f"Connection failed: {exc}"}
            )

    def _append_chat(self, sender: str, text: str) -> None:
        self.chat.configure(state="normal")
        self.chat.insert("end", f"{sender}: {text}\n")
        self.chat.see("end")
        self.chat.configure(state="disabled")

    def _append_event(self, message: str) -> None:
        self.events_text.configure(state="normal")
        self.events_text.insert("end", f"{message}\n")
        self.events_text.see("end")
        self.events_text.configure(state="disabled")

    def _refresh_security(self) -> None:
        outgoing = "A_TO_B" if self.client.role == "A" else "B_TO_A"
        incoming = "B_TO_A" if self.client.role == "A" else "A_TO_B"
        last = self.client.replay.get_last_accepted(incoming)
        authenticated = "Authenticated" if self.client.handshake_event.is_set() else "Not Established"
        self.security_label.configure(
            text=(
                "Encryption: AES-256-GCM\n"
                "Session Authentication: HMAC-SHA256\n"
                "Replay Protection: Active\n"
                f"Session: {authenticated}\n"
                f"Send Counter: {self.client.send_counter}\n"
                f"Last Accepted Counter: {last}\n"
                f"Direction: {outgoing}\n"
            )
        )

    def _poll_events(self) -> None:
        if self.closed:
            return
        try:
            while True:
                item = self.events.get_nowait()
                event = item["event"]
                message = item["message"]
                if event == "relay_connected":
                    self.relay_status.configure(text="Relay Status: ● Connected")
                    self._append_event("[SESSION] Relay connected")
                elif event == "relay_disconnected":
                    self.relay_status.configure(text="Relay Status: ● Disconnected")
                    self.session_status.configure(
                        text="Session Status: ○ Connection Closed"
                    )
                    self.send_button.state(["disabled"])
                    self.replay_button.state(["disabled"])
                    self.tamper_button.state(["disabled"])
                    self._append_event(f"[SECURITY ALERT] {message}")
                elif event == "session_established":
                    self.session_status.configure(
                        text="Session Status: ● Secure Session Established"
                    )
                    self.send_button.state(["!disabled"])
                    self.replay_button.state(["disabled"])
                    self.tamper_button.state(["disabled"])
                    self._append_event("[SECURE] HMAC session authentication successful")
                    self._refresh_security()
                elif event == "session_auth_failed":
                    self.session_status.configure(
                        text="Session Status: ● Session Authentication Failed"
                    )
                    self.send_button.state(["disabled"])
                    self._append_event(f"[SECURITY ALERT] {message}")
                elif event == "message_encrypted":
                    self._append_event(f"[CRYPTO] {message}")
                    self._refresh_security()
                    if self.client.last_sent_packet is not None:
                        self.replay_button.state(["!disabled"])
                        self.tamper_button.state(["!disabled"])
                elif event == "message_received":
                    self._append_chat(self.client.peer_id, message)
                    self._append_event(
                        "[CRYPTO] Authenticated message successfully decrypted"
                    )
                    self._refresh_security()
                elif event == "replay_accepted":
                    self._append_event(f"[REPLAY] ✓ {message}")
                    self._refresh_security()
                elif event == "replay_rejected":
                    self._append_event(f"[REPLAY] ⚠ {message}")
                    self._refresh_security()
                elif event == "authentication_failed":
                    self._append_event(f"[SECURITY ALERT] {message}")
                    self._refresh_security()
                elif event == "malformed_packet":
                    self._append_event(f"[SECURITY ALERT] {message}")
                elif event == "demo_replay":
                    self._append_event(f"[DEMO] {message}")
                elif event == "demo_tamper":
                    self._append_event(f"[DEMO] {message}")
                elif event == "security_alert":
                    self._append_event(f"[SECURITY ALERT] {message}")
                elif event == "connection_closed":
                    self.relay_status.configure(text="Relay Status: ● Disconnected")
        except queue.Empty:
            pass
        self.root.after(50, self._poll_events)

    def send_message(self) -> None:
        text = self.message_entry.get()
        try:
            self.client.send_text(text)
        except (RuntimeError, OverflowError, ValueError) as exc:
            self._append_event(f"[SECURITY ALERT] {exc}")
            return
        self._append_chat(self.client.client_id, text)
        self.message_entry.delete(0, "end")

    def replay_last_packet(self) -> None:
        try:
            self.client.replay_last_packet()
        except RuntimeError as exc:
            self._append_event(f"[SECURITY ALERT] {exc}")

    def tamper_last_packet(self) -> None:
        try:
            self.client.tamper_last_packet()
        except RuntimeError as exc:
            self._append_event(f"[SECURITY ALERT] {exc}")

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.client.close()
        self.root.destroy()


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="CSEG3040 Tkinter secure messaging demonstration"
    )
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
    try:
        client = ChatClient(
            args.id,
            args.peer,
            args.secret,
            args.host,
            args.port,
        )
    except (OSError, ValueError) as exc:
        root = tk.Tk()
        root.withdraw()
        messagebox.showerror("Setup failed", str(exc))
        root.destroy()
        return 1

    root = tk.Tk()
    SecureMessagingGUI(root, client)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
