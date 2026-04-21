# BLG 478E – Network Security Homework (Spring 2026)

Secure communication between **Alice** and **Bob** mediated by a **KDC** (Key
Distribution Center), using AES-256 for confidentiality and SHA-256 for
integrity. All three entities are separate Python processes communicating over
TCP sockets on localhost.

> Student: **150210091**
> Plaintext message `M`: `"150210091 Network Sec."`

---

## 1. Protocol (from the assignment – Figure 1)

```
Alice ------ request(ID_A, ID_B) --------> KDC
                                          (generates random K_S)
Alice <----- E(K_A-KDC, K_S)  ------------ KDC
Alice <----- E(K_B-KDC, K_S || ID_A) ----- KDC     # "ticket" for Bob
Alice ------ E(K_B-KDC, K_S || ID_A) ----> Bob
                                          D(K_B-KDC, ...) -> K_S, ID_A
Alice ------ E(K_S, M || H(M)) ----------> Bob
                                          D(K_S, ...) -> M, H(M)
                                          compare with SHA-256(M)
```

### Guarantees
| Primitive | Provides | How |
|-----------|----------|-----|
| KDC + master keys | Authenticated key distribution | Only someone holding `K_B-KDC` can open the ticket; `ID_A` inside binds `K_S` to Alice |
| AES-256-CBC (random IV) | **Confidentiality** | Eavesdroppers on the network see only ciphertext |
| SHA-256 over `M`, encrypted with `K_S` | **Integrity** | Any modification of `M` or `H(M)` changes the recomputed hash, detected by Bob |

### Limitations (discussed in the report)
- No nonces / timestamps → vulnerable to replay attacks (fixed in Kerberos).
- Hash rather than HMAC → relies on the encryption layer for tag secrecy.
  AES-GCM or HMAC-SHA-256 would be stronger.
- Master keys hardcoded for simulation only.

---

## 2. File layout

| File | Purpose |
|------|---------|
| `config.py` | Ports, IDs, pre-shared master keys, student message |
| `crypto_utils.py` | AES-256-CBC, SHA-256, length-prefixed TCP framing |
| `kdc.py` | KDC server – generates `K_S`, issues blobs to Alice |
| `bob.py` | Bob – decrypts ticket, decrypts message, verifies hash |
| `alice.py` | Alice – talks to KDC, forwards ticket, sends `E(K_S, M‖H(M))` |
| `alice_tamper.py` | Same as Alice, but flips 1 bit of `H(M)` for the integrity test |
| `baseline_sender.py` / `baseline_receiver.py` | INSECURE plaintext transmission for the baseline Wireshark capture |
| `requirements.txt` | `cryptography` library |
| `report/` | Report (DOCX/PDF) + screenshots |

Ports: KDC `9001`, Bob `9002`, baseline `9003`.

---

## 3. Setup

```bash
python -m venv .venv
# Windows:
.venv\Scripts\activate
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

Install **Wireshark** with **Npcap** (choose "Support loopback traffic" during
Npcap setup on Windows).

---

## 4. Running the honest flow

Open **three** terminals, in this order:

```bash
# Terminal 1
python bob.py

# Terminal 2
python kdc.py

# Terminal 3
python alice.py
```

Expected: Alice prints the plaintext, hash, and ciphertext; Bob prints the
decrypted values and `VERIFIED`.

### Integrity test (Verification Failed)

Restart Bob (Ctrl-C then `python bob.py` again) and then:

```bash
python alice_tamper.py
```

Bob should print `VERIFICATION FAILED`.

### Baseline (plaintext on the wire)

```bash
# Terminal A
python baseline_receiver.py
# Terminal B
python baseline_sender.py
```

---

## 5. Capturing traffic in Wireshark

1. Start Wireshark → select **"Adapter for loopback traffic capture"** (Npcap).
2. Apply a display filter:
   - Baseline:   `tcp.port == 9003`
   - Secure:     `tcp.port == 9002`  (Alice → Bob data channel)
   - KDC:        `tcp.port == 9001`  (Alice ↔ KDC)
3. Run the matching scripts.
4. Right-click any captured packet → **Follow → TCP Stream**.
   - On port 9003 you will see `150210091 Network Sec.` in clear.
   - On port 9002 you will see only binary ciphertext.

---

## 6. Reproducing the report

The report must include:
- **Baseline Transmission** screenshot (plaintext visible).
- **Secured Transmission** screenshot (ciphertext, unreadable).
- **Proof of Implementation** screenshots of KDC / Alice / Bob terminals
  showing all keys, ciphertexts, hashes, and decrypted values.
- **Integrity Test** screenshot (`alice_tamper.py` run, Bob prints
  "Verification Failed").

See `report/` for the template.

---

## 7. Security disclaimer

The master keys in `config.py` are hardcoded for a **simulation only**.
Never do this in real software.
