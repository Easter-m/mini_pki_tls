# Mini PKI & TLS Handshake Simulator

A desktop application built for a Cryptography II final project, demonstrating core Public Key Infrastructure (PKI) concepts and a simulated TLS handshake, backed by real cryptographic operations.

## Features

- **Root CA Generation** — Creates a self-signed RSA-2048 root Certificate Authority.
- **Certificate Issuance** — Issues a server certificate (`localhost`) signed by the root CA, establishing a chain of trust.
- **Certificate Validation** — Verifies a certificate's signature against the CA's public key and checks its validity dates, correctly accepting trusted certificates and rejecting untrusted ones.
- **TLS Handshake Simulation** — Visually steps through a simplified TLS handshake (ClientHello → ServerHello → Certificate exchange → session key generation) with a live progress bar.
- **Secure Messaging** — Generates a real AES-256 session key and encrypts/decrypts a user-provided message using AES-CBC with PKCS7 padding.
- **Certificate Inspector** — View full details (subject, issuer, serial number, validity period) of the CA and server certificates in a popup window.
- **Activity Logging** — All actions are logged on-screen and persisted to `logs/activity.log`.

## Tech Stack

- **Python 3.12**
- **Tkinter** — GUI
- **[cryptography](https://cryptography.io/)** — RSA key generation, X.509 certificates, AES encryption

## Project Structure

```
mini_pki_tls/
├── gui.py              # Tkinter GUI and application logic (entry point)
├── crypto_utils.py     # RSA/X.509 certificate functions + AES encryption
├── tls_simulator.py    # TLS handshake step definitions
├── certs/              # Generated certificates and keys (not committed)
└── logs/               # Activity log (not committed)
```

## How to Run

1. Clone the repository:
```
   git clone https://github.com/Easter-m/mini_pki_tls.git
   cd mini_pki_tls
```

2. (Recommended) Create and activate a virtual environment:
```
   python -m venv .venv
   .venv\Scripts\activate     # Windows
```

3. Install dependencies:
```
   pip install cryptography
```

4. Run the application:
```
   python gui.py
```

## Usage

1. Click **Generate CA** to create a self-signed root certificate authority.
2. Click **Issue Server Certificate** to generate and sign a certificate for `localhost`.
3. Click **Validate Certificate** to verify the certificate's signature and validity.
4. Click **Simulate TLS Handshake** to watch a step-by-step handshake animation.
5. Type a message and click **Send Secure Message** to see it encrypted and decrypted with AES-256.
6. Use **View Certificate Details** to inspect the CA and server certificates.
7. Use **Reset Simulator** to clear all state and start over.

## Author

Built by Mary Easter — Cryptography II, Strathmore University.