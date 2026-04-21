"""
bob.py
======
Bob (the receiver).

Role in the protocol
--------------------
1. Listen on BOB_PORT. Accept one connection from Alice.
2. Receive the KDC-issued ticket  E(K_B-KDC, K_S || ID_A)  and decrypt it
   with his master key K_B-KDC. From the plaintext he learns:
        - K_S   (the session key for this conversation)
        - ID_A  (who the KDC said he is talking to)
3. Receive the actual ciphertext  E(K_S, M || H(M))  and decrypt with K_S.
4. Split into M and received_hash, recompute SHA-256(M) locally,
   and compare.  If they match he prints 'Verified'; otherwise he prints
   'Verification Failed' -- this is the integrity check.

Run:  python bob.py
"""

import socket

from config import HOST, BOB_PORT, ID_A, K_B_KDC
from crypto_utils import aes_decrypt, sha256, recv_msg, hx


def handle_alice(conn: socket.socket) -> None:
    # -------------------------------------------------------------------
    # Step 5: receive the KDC ticket relayed by Alice.
    # -------------------------------------------------------------------
    ticket = recv_msg(conn)
    print(f"[BOB] Step 5 | ticket (cipher, iv+ct) = {hx(ticket)}")

    # Decrypt with Bob's master key to recover  K_S || ID_A.
    plain = aes_decrypt(K_B_KDC, ticket)

    # K_S is always 32 bytes (AES-256); everything after is ID_A.
    k_s, id_a = plain[:32], plain[32:]
    print(f"[BOB]        | decrypted -> K_S  = {hx(k_s)}")
    print(f"[BOB]        | decrypted -> ID_A = {id_a!r}")

    # Refuse if the ticket was minted for somebody we do not expect.
    if id_a != ID_A:
        print("[BOB]        | ID_A mismatch -> aborting")
        return

    # -------------------------------------------------------------------
    # Step 6: receive the encrypted message and decrypt with K_S.
    # -------------------------------------------------------------------
    encrypted_msg = recv_msg(conn)
    print(f"[BOB] Step 6 | E(K_S, M||H(M))         = {hx(encrypted_msg)}")

    m_with_hash = aes_decrypt(k_s, encrypted_msg)

    # SHA-256 digest is always 32 bytes, so:
    #     M          = everything except the last 32 bytes
    #     H(M) sent  = the last 32 bytes
    m, received_hash = m_with_hash[:-32], m_with_hash[-32:]
    print(f"[BOB]        | decrypted M             = {m!r}")
    print(f"[BOB]        | received  H(M)          = {hx(received_hash)}")

    # -------------------------------------------------------------------
    # Step 7: recompute H(M) locally and compare.
    # This is the INTEGRITY check. Any change to M or to H(M) in transit
    # will make the two hashes differ.
    # -------------------------------------------------------------------
    computed_hash = sha256(m)
    print(f"[BOB]        | computed  H(M)          = {hx(computed_hash)}")

    if computed_hash == received_hash:
        print("[BOB]        |  VERIFIED : integrity check PASSED.\n")
    else:
        print("[BOB]        |  VERIFICATION FAILED : hashes do not match!\n")


def main() -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, BOB_PORT))
        server.listen()
        print(f"[BOB] listening on {HOST}:{BOB_PORT}")
        print(f"[BOB] K_B-KDC = {hx(K_B_KDC)}\n")

        while True:
            conn, addr = server.accept()
            with conn:
                print(f"[BOB] connection from {addr}")
                try:
                    handle_alice(conn)
                except Exception as e:
                    print(f"[BOB] error: {e}")


if __name__ == "__main__":
    main()
