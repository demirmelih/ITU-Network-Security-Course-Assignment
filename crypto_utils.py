"""
crypto_utils.py
===============
Shared cryptographic and networking helpers for the KDC protocol.

Primitives used (as required by the assignment):
    - AES-256 in CBC mode with PKCS7 padding  -> symmetric encryption
    - SHA-256                                  -> hashing (integrity check)
    - Length-prefixed framing over TCP         -> reliable message boundaries

Why AES-256-CBC with a random IV?
---------------------------------
AES in CBC mode needs a 16-byte Initialization Vector (IV) that must be
unpredictable and different for every message encrypted under the same key.
We generate one with os.urandom and prepend it to the ciphertext, so the
receiver can read it back BEFORE decrypting.
Consequence: encrypting the SAME plaintext twice produces DIFFERENT ciphertexts,
which is exactly what we want for confidentiality.

Why length-prefixed framing?
----------------------------
TCP is a byte stream, not a message stream. recv() can return short reads
or coalesce multiple sends. We put a 4-byte big-endian length in front of
every logical message so the reader always knows how many bytes to expect.
"""

import os
import socket
import struct
import hashlib

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.padding import PKCS7


# --------------------------------------------------------------------------
# AES-256-CBC
# --------------------------------------------------------------------------

AES_KEY_SIZE = 32      # 256 bits  -> "AES-256"
AES_BLOCK_SIZE = 16    # AES always has a 128-bit block, regardless of key


def aes_encrypt(key: bytes, plaintext: bytes) -> bytes:
    """
    Encrypt `plaintext` under `key` with AES-256-CBC.

    Returns:
        iv (16 bytes) || ciphertext
        -- i.e. the IV is prepended so the receiver can recover it.
    """
    assert len(key) == AES_KEY_SIZE, "AES-256 requires a 32-byte key"

    # 1) Fresh random IV for this message.
    iv = os.urandom(AES_BLOCK_SIZE)

    # 2) CBC requires the plaintext length to be a multiple of the block size,
    #    so we pad with PKCS7 (adds 1..16 bytes whose value = number of pad bytes).
    padder = PKCS7(AES_BLOCK_SIZE * 8).padder()
    padded = padder.update(plaintext) + padder.finalize()

    # 3) Encrypt.
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    ciphertext = cipher.encryptor().update(padded) + cipher.encryptor().finalize()

    # 4) Return iv || ciphertext so the whole blob can be sent as one chunk.
    return iv + ciphertext


def aes_decrypt(key: bytes, blob: bytes) -> bytes:
    """
    Reverse of aes_encrypt. Splits off the leading 16-byte IV, decrypts,
    then strips the PKCS7 padding to recover the original plaintext.
    """
    assert len(key) == AES_KEY_SIZE, "AES-256 requires a 32-byte key"

    iv, ciphertext = blob[:AES_BLOCK_SIZE], blob[AES_BLOCK_SIZE:]

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    padded = cipher.decryptor().update(ciphertext) + cipher.decryptor().finalize()

    unpadder = PKCS7(AES_BLOCK_SIZE * 8).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


# --------------------------------------------------------------------------
# SHA-256
# --------------------------------------------------------------------------

def sha256(data: bytes) -> bytes:
    """Return the raw 32-byte SHA-256 digest of `data`."""
    return hashlib.sha256(data).digest()


# --------------------------------------------------------------------------
# Length-prefixed TCP framing
# --------------------------------------------------------------------------
# Format on the wire:
#     [ 4 bytes big-endian length N ] [ N bytes of payload ]

def send_msg(sock: socket.socket, data: bytes) -> None:
    """Send one length-prefixed message."""
    sock.sendall(struct.pack("!I", len(data)) + data)


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    """Read exactly n bytes or raise if the peer closes early."""
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection prematurely")
        buf += chunk
    return buf


def recv_msg(sock: socket.socket) -> bytes:
    """Receive exactly one length-prefixed message."""
    (length,) = struct.unpack("!I", _recv_exact(sock, 4))
    return _recv_exact(sock, length)


# --------------------------------------------------------------------------
# Pretty-print helper
# --------------------------------------------------------------------------

def hx(b: bytes) -> str:
    """Hex string for terminal display (used heavily in logs)."""
    return b.hex()
