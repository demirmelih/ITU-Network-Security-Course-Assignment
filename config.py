"""
config.py
=========
Shared configuration for the KDC simulation.

IMPORTANT DISCLAIMER
--------------------
In a real deployment, master keys must NEVER be hardcoded and must NEVER
be committed to source control. They would be provisioned out-of-band and
stored in a secure keystore / HSM. We hardcode them here ONLY because the
assignment explicitly models a pre-shared-key setup, and all three entities
need to agree on the same values on a single machine.
"""

# ---- Network ----
HOST = "127.0.0.1"
KDC_PORT = 9001       # KDC listens here
BOB_PORT = 9002       # Bob listens here
BASELINE_PORT = 9003  # only for the plaintext baseline Wireshark capture

# ---- Identities ----
# The assignment uses IDs ID_A and ID_B. Human-readable bytes are enough.
ID_A = b"Alice"
ID_B = b"Bob"

# ---- Pre-shared 256-bit master keys ----
# K_A-KDC : shared between Alice and the KDC.
# K_B-KDC : shared between Bob   and the KDC.
# Each key is exactly 32 bytes = 256 bits as required for AES-256.
K_A_KDC = bytes.fromhex(
    "00112233445566778899aabbccddeeff"
    "00112233445566778899aabbccddeeff"
)
K_B_KDC = bytes.fromhex(
    "ffeeddccbbaa99887766554433221100"
    "ffeeddccbbaa99887766554433221100"
)

# ---- The plaintext message M ----
# Must contain the student number per the assignment.
STUDENT_MESSAGE = "150210091 Network Sec."
