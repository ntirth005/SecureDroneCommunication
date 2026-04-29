# Secure Drone Communication System: Technical Report

## 1. System Design
The objective of this system is to establish a secure, authenticated, and resilient communication channel between a Drone (Client) and a Ground Control Station (Server). The architecture is designed to fulfill the core pillars of the CIA Triad (Confidentiality, Integrity, and Availability) using the following cryptographic primitives:
*   **Authentication (PBKDF2-HMAC-SHA256):** Verifies the identity of the drone using heavily salted and hashed passwords to prevent unauthorized access.
*   **Key Exchange (ECDH on SECP256R1):** Establishes a shared symmetric secret mathematically. Both parties exchange ECDH public keys over the network to independently derive the exact same secret without ever transmitting it.
*   **Hybrid Encryption (AES-256-CTR & RSA-2048):** Ensures **Confidentiality**. The drone generates a high-speed AES session key to encrypt the telemetry data. This AES key is securely transmitted to the Ground Station using RSA-2048 public key cryptography.
*   **Message Integrity & Non-Repudiation (HMAC-SHA256 & ECDSA):** Ensures **Integrity** and Authenticity. A Message Authentication Code (MAC) is generated for the ciphertext using the ECDH shared secret, which is then digitally signed using the drone's ECC private key (ECDSA).

### System Architecture Diagram
```mermaid
sequenceDiagram
    participant D as Drone (Client)
    participant G as Ground Station (Server)

    Note over D,G: Phase 1: Authentication
    D->>G: Authenticate (Drone ID + Password)
    G-->>D: Auth Success (Verified via PBKDF2 Hash)

    Note over D,G: Phase 2: Key Exchange (ECDH)
    D->>G: Transmit ECDH Public Key
    G->>D: Transmit ECDH Public Key
    Note over D,G: Both mathematically derive identical Shared Secret

    Note over D,G: Phase 3: Hybrid Encryption Setup
    G->>D: Transmit Station's RSA-2048 Public Key
    D->>G: Transmit Drone's ECDSA Public Key
    Note over D: Generate AES-256 Session Key
    D->>G: Transmit AES Key (Encrypted via RSA Pub Key)
    Note over G: Decrypt AES Key via RSA Private Key

    Note over D,G: Phase 4: Secure Data Transmission
    Note over D: Create Telemetry Data + Timestamp
    Note over D: Encrypt Data (AES-CTR + Nonce)
    Note over D: Generate MAC over Ciphertext (using ECDH Secret)
    Note over D: Sign MAC (using ECDSA Private Key)
    D->>G: Send [Nonce, Ciphertext, MAC, Signature]

    Note over D,G: Phase 5: Verification
    Note over G: Verify ECDSA Signature (using Drone's Pub Key)
    Note over G: Verify MAC Integrity (using ECDH Secret)
    Note over G: Decrypt AES Ciphertext (using AES Key)
    Note over G: Validate Timestamp Freshness (5s window)
    Note over G: Telemetry Accepted!
```

## 2. Explanation of Implementation
The system is built in Python using the standard `cryptography` library. To maximize readability and modularity, the codebase is separated into four sequential files:
*   **`authentication.py`:** Manages identity and persistent credential storage (`database.json`). It handles the generation of 16-byte random salts and executes the `PBKDF2-HMAC-SHA256` hashing algorithm to securely register and verify drone passwords.
*   **`key_exchange.py`:** Manages the mathematical handshake. It uses the `SECP256R1` elliptic curve to perform an Elliptic Curve Diffie-Hellman (ECDH) exchange, deriving a shared symmetric secret used exclusively for MAC generation.
*   **`encryption.py`:** The core "Crypto Toolkit" centralizing all cryptographic primitives. It contains modular methods for generating RSA/ECC key pairs, exporting them to hardware-specific `.pem` files, performing AES-CTR mode symmetric encryption with unique random nonces, and handling ECDSA digital signatures.
*   **`main.py`:** The primary driver script. It provides an interactive terminal UI with processing animations, sequences the connection into 5 logical phases (Authentication, Key Exchange, Hybrid Setup, Transmission, Verification), embeds timestamps into the payload for freshness, and executes the simulated attack scenarios.

## 3. Security Analysis

### What Attacks Are Prevented?
*   **Man-in-the-Middle (MitM) Attack:** Prevented via **HMAC Integrity Checks**. If an adversary intercepts and flips even a single bit of the AES ciphertext in transit, the Ground Station's locally re-computed MAC will completely mismatch the received MAC, triggering an immediate payload rejection.
*   **Replay Attack:** Prevented via a **Timestamp Freshness Window**. The drone embeds the current Unix timestamp directly into the plaintext JSON payload *before* encryption. The Ground Station compares this timestamp to its system clock; messages older than a strict 5-second window are discarded as stale, rendering intercepted payloads useless.
*   **Eavesdropping (Packet Sniffing):** Prevented via **Hybrid Cryptography**. An attacker sniffing the network can capture the raw ciphertext, but they cannot decrypt it without the AES session key. Furthermore, they cannot intercept the AES session key because it is protected by the Ground Station's RSA-2048 encryption.

### What Are The Limitations?
While highly secure, the current implementation has a few simulated limitations:
1.  **Denial of Service (DoS):** The system does not currently implement network rate-limiting or anti-jamming mechanisms. An attacker could flood the Ground Station with fake connection requests or radio frequency interference, disrupting availability.
2.  **Time Synchronization:** The Replay protection relies on a strict 5-second freshness window. This requires the internal clocks of both the Drone and Ground Station to be perfectly synchronized (e.g., via secure NTP or GPS time). If clock drift occurs, perfectly valid telemetry data might be incorrectly rejected as a replay attack.
