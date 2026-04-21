"""
kdc.py
======
The Key Distribution Center (KDC).

Role in the protocol
--------------------
The KDC is the trusted third party. It knows the master key of every user
(K_A-KDC, K_B-KDC in this homework). It does NOT know, and does not need
to know, the plaintext message M. Its sole job here is:

    Given request(ID_A, ID_B):
      1. Generate a fresh 256-bit random session key K_S.
      2. Return to Alice TWO encrypted blobs:
            (a) E(K_A-KDC, K_S)
                -> Alice can decrypt this with HER master key to learn K_S.
            (b) E(K_B-KDC, K_S || ID_A)
                -> Opaque to Alice (she does not know K_B-KDC).
                   She relays it to Bob, who can decrypt it to learn K_S
                   and confirm it was minted for communication with Alice.

Why include ID_A inside the ticket?
-----------------------------------
To bind the session key to Alice's identity. If an attacker intercepted an
old ticket made for someone else, Bob would see the wrong ID_A and abort.

Run:  python kdc.py
"""

import os
import socket

from config import HOST, KDC_PORT, ID_A, ID_B, K_A_KDC, K_B_KDC
from crypto_utils import aes_encrypt, send_msg, recv_msg, hx


def handle_client(conn: socket.socket) -> None:
    # -------------------------------------------------------------------
    # Step 1: receive request(ID_A, ID_B) from Alice (both in clear).
    # -------------------------------------------------------------------
    id_a = recv_msg(conn)
    id_b = recv_msg(conn)
    print(f"[KDC] Step 1 | received request  ID_A={id_a!r}  ID_B={id_b!r}")

    # Sanity check: only serve identities we know about.
    if id_a != ID_A or id_b != ID_B:
        print("[KDC]        | unknown identity -> aborting")
        return

    # -------------------------------------------------------------------
    # Step 2: generate a fresh random session key K_S (256 bits).
    # os.urandom is a cryptographically-secure RNG on all platforms.
    # -------------------------------------------------------------------
    k_s = os.urandom(32)
    print(f"[KDC] Step 2 | generated K_S = {hx(k_s)}")

    # -------------------------------------------------------------------
    # Step 3: build the two encrypted blobs.
    # -------------------------------------------------------------------
    blob_for_alice = aes_encrypt(K_A_KDC, k_s)           # E(K_A-KDC, K_S)
    ticket_for_bob = aes_encrypt(K_B_KDC, k_s + id_a)    # E(K_B-KDC, K_S || ID_A)

    print(f"[KDC] Step 3 | E(K_A-KDC, K_S)       = {hx(blob_for_alice)}")
    print(f"[KDC] Step 4 | E(K_B-KDC, K_S||ID_A) = {hx(ticket_for_bob)}")

    # -------------------------------------------------------------------
    # Send both blobs back to Alice (order matters; Alice reads them in order).
    # -------------------------------------------------------------------
    send_msg(conn, blob_for_alice)
    send_msg(conn, ticket_for_bob)
    print("[KDC]        | both blobs sent to Alice. Done.\n")


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        # SO_REUSEADDR lets us restart the KDC quickly without TIME_WAIT errors.
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, KDC_PORT))
        server.listen()
        print(f"[KDC] listening on {HOST}:{KDC_PORT}")
        print(f"[KDC] K_A-KDC = {hx(K_A_KDC)}")
        print(f"[KDC] K_B-KDC = {hx(K_B_KDC)}\n")

        while True:
            conn, addr = server.accept()
            with conn:
                print(f"[KDC] connection from {addr}")
                try:
                    handle_client(conn)
                except Exception as e:
                    print(f"[KDC] error while handling client: {e}")


if __name__ == "__main__":
    main()
