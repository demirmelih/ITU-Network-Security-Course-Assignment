"""
baseline_receiver.py
====================
Matching receiver for baseline_sender.py. Listens on BASELINE_PORT and
prints whatever it receives. Plaintext, no crypto.

Run BEFORE baseline_sender.py:
    python baseline_receiver.py
"""

import socket

from config import HOST, BASELINE_PORT


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, BASELINE_PORT))
        server.listen()
        print(f"[BASELINE-RECV] listening on {HOST}:{BASELINE_PORT}")

        conn, addr = server.accept()
        with conn:
            print(f"[BASELINE-RECV] connection from {addr}")
            data = conn.recv(4096)
            print(f"[BASELINE-RECV] received PLAINTEXT: {data!r}")


if __name__ == "__main__":
    main()
