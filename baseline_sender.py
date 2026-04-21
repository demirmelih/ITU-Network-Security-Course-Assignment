"""
baseline_sender.py
==================
INSECURE sender. No KDC, no encryption, no hash -- just raw TCP.

This script exists ONLY to produce the 'Baseline Transmission' screenshot
required by the assignment, where the plaintext message M must be clearly
visible on the wire in Wireshark (e.g. via 'Follow TCP Stream').

Run AFTER starting baseline_receiver.py:
    python baseline_sender.py
"""

import socket

from config import HOST, BASELINE_PORT, STUDENT_MESSAGE


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, BASELINE_PORT))
        data = STUDENT_MESSAGE.encode("utf-8")
        print(f"[BASELINE-SENDER] sending PLAINTEXT: {data!r}")
        s.sendall(data)
        print("[BASELINE-SENDER] sent. Check Wireshark -- the string should be "
              "readable in the TCP payload.")


if __name__ == "__main__":
    main()
