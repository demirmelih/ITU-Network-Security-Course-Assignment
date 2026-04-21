"""
alice.py
========
Alice (the sender).

Role in the protocol
--------------------
1. Connect to the KDC and send  request(ID_A, ID_B).
2. Receive two blobs from the KDC:
       (a) E(K_A-KDC, K_S)          -> decrypt with Alice's master key to get K_S
       (b) E(K_B-KDC, K_S || ID_A)  -> opaque ticket for Bob (Alice cannot read it)
3. Connect to Bob on a fresh TCP connection.
4. Send the ticket to Bob.
5. Build M || H(M), encrypt with K_S, send the ciphertext to Bob.

Note: this module exposes main(tamper=False). alice_tamper.py reuses it
with tamper=True to flip one bit of H(M) and trigger the integrity failure.

Run:  python alice.py
"""

import socket

from config import (
    HOST, KDC_PORT, BOB_PORT,
    ID_A, ID_B, K_A_KDC,
    STUDENT_MESSAGE,
)
from crypto_utils import (
    aes_decrypt, aes_encrypt, sha256,
    send_msg, recv_msg, hx,
)


def get_session_key_from_kdc() -> tuple[bytes, bytes]:
    """
    Talk to the KDC. Return (K_S, ticket_for_Bob).

    The ticket is returned as opaque bytes: Alice can only forward it,
    not read or modify it (she does not know K_B-KDC).
    """
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, KDC_PORT))

        # Step 1: send the request. Both IDs go in the clear -- they are
        # just public identifiers, not secrets.
        print(f"[ALICE] Step 1 | -> KDC request(ID_A={ID_A!r}, ID_B={ID_B!r})")
        send_msg(s, ID_A)
        send_msg(s, ID_B)

        # Receive the KDC response: two length-prefixed blobs.
        blob_for_alice = recv_msg(s)
        ticket_for_bob = recv_msg(s)

    print(f"[ALICE] Step 3 | E(K_A-KDC, K_S)           = {hx(blob_for_alice)}")
    print(f"[ALICE] Step 4 | E(K_B-KDC, K_S||ID_A)     = {hx(ticket_for_bob)}")

    # Decrypt blob (a) with Alice's master key to learn K_S.
    k_s = aes_decrypt(K_A_KDC, blob_for_alice)
    print(f"[ALICE]        | decrypted -> K_S          = {hx(k_s)}")

    return k_s, ticket_for_bob


def send_secure_message(k_s: bytes, ticket: bytes, *, tamper: bool = False) -> None:
    """
    Send the ticket and then E(K_S, M || H(M)) to Bob.

    If tamper=True, flip one bit of H(M) BEFORE encryption. This simulates
    an attacker corrupting the integrity tag (or random network corruption)
    and causes Bob's hash comparison to fail.
    """
    # Build the plaintext message and its SHA-256 digest.
    m = STUDENT_MESSAGE.encode("utf-8")
    h = sha256(m)

    if tamper:
        # XOR the lowest bit of the first byte of H(M) -- a single-bit flip.
        h = bytes([h[0] ^ 0x01]) + h[1:]
        print("[ALICE]        | ** TAMPER ** flipped 1 bit in H(M) **")

    print(f"[ALICE]        | M    (plaintext)          = {m!r}")
    print(f"[ALICE]        | H(M) (SHA-256, 32 bytes)  = {hx(h)}")

    # Concatenate M || H(M) and encrypt the whole thing with the session key.
    payload = m + h
    ciphertext = aes_encrypt(k_s, payload)
    print(f"[ALICE] Step 6 | E(K_S, M||H(M))           = {hx(ciphertext)}")

    # Open a fresh TCP connection to Bob and deliver both messages.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, BOB_PORT))

        # Step 5: forward the KDC ticket so Bob can recover K_S.
        send_msg(s, ticket)

        # Step 6: send the encrypted M || H(M).
        send_msg(s, ciphertext)

        print("[ALICE]        | ticket + ciphertext sent to Bob. Done.\n")


def main(tamper: bool = False) -> None:
    k_s, ticket = get_session_key_from_kdc()
    send_secure_message(k_s, ticket, tamper=tamper)


if __name__ == "__main__":
    main()
