"""
alice_tamper.py
===============
Runs the same Alice flow as alice.py, but flips one bit of H(M) just before
encryption. This is the 'Integrity Test' required by the assignment: when Bob
recomputes SHA-256(M) locally, it will NOT match the received (tampered) hash,
and Bob's terminal must print 'Verification Failed'.

Run:  python alice_tamper.py
"""

from alice import main

if __name__ == "__main__":
    main(tamper=True)
