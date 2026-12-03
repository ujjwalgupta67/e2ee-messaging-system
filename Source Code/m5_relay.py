"""CSEG3040 TCP relay: routes line-delimited packets without chat keys."""

import argparse
import socket
import threading
from typing import Dict, Optional

from m3_packet import PacketLineFramer, decode_packet_line


HOST = "127.0.0.1"
PORT = 9000


class RelayServer:
    def __init__(
        self,
        host: str = HOST,
        port: int = PORT,
        event_callback=None,
    ) -> None:
        self.host = host
        self.port = port
        self._clients: Dict[str, socket.socket] = {}
        self._socket_to_id: Dict[socket.socket, str] = {}
        self._pending_hello: Dict[str, bytes] = {}
        self._lock = threading.Lock()
        self._listener: Optional[socket.socket] = None
        self.event_callback = event_callback
        self._stop_event = threading.Event()

    def _emit(self, event: str, message: str, packet=None) -> None:
        if self.event_callback is not None:
            try:
                self.event_callback(
                    {
                        "event": event,
                        "message": message,
                        "packet": packet,
                    }
                )
            except Exception:
                pass

    def start_in_thread(self) -> threading.Thread:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, self.port))
        listener.listen()
        self._listener = listener
        if self.port == 0:
            self.port = listener.getsockname()[1]
        thread = threading.Thread(target=self._serve, daemon=True)
        thread.start()
        return thread

    def stop(self) -> None:
        self._stop_event.set()
        listener = self._listener
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        with self._lock:
            connections = list(self._socket_to_id)
        for connection in connections:
            try:
                connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                connection.close()
            except OSError:
                pass

    def _serve(self) -> None:
        listener = self._listener
        if listener is None:
            raise RuntimeError("relay listener is not initialized")
        try:
            while not self._stop_event.is_set():
                connection, address = listener.accept()
                thread = threading.Thread(
                    target=self._handle_client,
                    args=(connection, address),
                    daemon=True,
                )
                thread.start()
        except OSError:
            if not self._stop_event.is_set():
                self._emit(
                    "relay_error",
                    "Relay listener stopped unexpectedly",
                )

    def start(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self.host, self.port))
            listener.listen()
            self._listener = listener
            print(f"[RELAY] listening on {self.host}:{self.port}")
            self._serve()
        except KeyboardInterrupt:
            print("\n[RELAY] stopping")
        finally:
            listener.close()

    def _handle_client(
        self,
        connection: socket.socket,
        address,
    ) -> None:
        framer = PacketLineFramer()
        client_id: Optional[str] = None
        try:
            while True:
                chunk = connection.recv(4096)
                if not chunk:
                    break
                lines, oversized = framer.feed(chunk)
                for _ in range(oversized):
                    print("[RELAY] SECURITY ALERT: oversized packet rejected")

                for line in lines:

                    try:
                        packet = decode_packet_line(line)
                    except (TypeError, ValueError) as exc:
                        print(f"[RELAY] SECURITY ALERT: malformed packet: {exc}")
                        continue

                    sender_id = packet["sender_id"]
                    receiver_id = packet["receiver_id"]
                    packet_type = packet["type"]

                    with self._lock:
                        registered_id = self._socket_to_id.get(connection)
                        if registered_id is None:
                            if packet_type != "HELLO" or sender_id in self._clients:
                                print("[RELAY] SECURITY ALERT: invalid client registration")
                                return
                            self._clients[sender_id] = connection
                            self._socket_to_id[connection] = sender_id
                        elif registered_id != sender_id:
                            print("[RELAY] SECURITY ALERT: sender ID changed")
                            return
                        destination = self._clients.get(receiver_id)
                        if packet_type == "HELLO":
                            pending = self._pending_hello.pop(sender_id, None)
                            if pending is not None:
                                try:
                                    connection.sendall(pending)
                                except OSError:
                                    print(
                                        f"[RELAY] HELLO routing failed for {receiver_id}"
                                    )

                    packet_size = len(line)
                    payload = packet.get("payload")
                    if isinstance(payload, str):
                        preview = payload[:24]
                        print(
                            f"[RELAY] type={packet_type} sender={sender_id} "
                            f"receiver={receiver_id} bytes={packet_size} "
                            f"ciphertext={preview}..."
                        )
                        self._emit(
                            "relay_packet",
                            f"{sender_id} \u2192 {receiver_id}",
                            packet,
                        )
                    else:
                        print(
                            f"[RELAY] type={packet_type} sender={sender_id} "
                            f"receiver={receiver_id} bytes={packet_size}"
                        )
                        self._emit(
                            "relay_packet",
                            f"{sender_id} \u2192 {receiver_id}",
                            packet,
                        )

                    if destination is not None:
                        try:
                            destination.sendall(line)
                        except OSError:
                            print(
                                f"[RELAY] routing failed for receiver={receiver_id}"
                            )
                    else:
                        print(
                            f"[RELAY] receiver {receiver_id} is not connected"
                        )
                        if packet_type == "HELLO":
                            with self._lock:
                                self._pending_hello[receiver_id] = line
        except OSError as exc:
            print(f"[RELAY] connection error: {exc}")
        finally:
            with self._lock:
                if client_id is None:
                    client_id = self._socket_to_id.pop(connection, None)
                else:
                    self._socket_to_id.pop(connection, None)
                if client_id is not None:
                    registered = self._clients.get(client_id)
                    if registered is connection:
                        del self._clients[client_id]
            try:
                connection.close()
            except OSError:
                pass


def main() -> int:
    parser = argparse.ArgumentParser(description="CSEG3040 line-oriented TCP relay")
    parser.add_argument("--host", default=HOST)
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()
    RelayServer(args.host, args.port).start()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
