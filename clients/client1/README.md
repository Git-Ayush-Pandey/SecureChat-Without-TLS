# Client 1

This directory represents a **chat client entity**.

The client:
- Owns its own key pair
- Has an X.509 certificate signed by the Intermediate CA
- Stores trusted Root CA certificates
- Establishes a secure encrypted channel with the server

---

## 📁 Directory Structure

### `certs/`
Contains all certificate-related material.

#### Files:
- `client.key` → Client private key
- `client.csr` → Certificate Signing Request
- `client.crt` → Signed client certificate
- `client_csr.cpp` → Generates private key + CSR
- `client_csr` → Compiled CSR generator
- `req_cert.cpp` → Sends CSR to CA Services
- `request_certificate` → Compiled certificate request tool

---

### `trust_store/`
- `root.crt` → Trusted Root CA certificate
- Used during server certificate validation

---

### `chat/`
Implements the secure chat logic.

#### Files:
- `client.cpp` → Client-side TCP + handshake + chat logic
- `crypto.cpp` → Cryptographic primitives (ECDHE, AES-GCM)
- `crypto.h` → Crypto function declarations
- `client` → Compiled chat client

---

## ▶️ How to Run

1. Generate key and CSR
```
cd certs
./client_csr
```

2. Request certificate
```
./request_certificate
```

3. Start chat client
```
cd ../chat
./client
```

---

## 🔐 Security Features

- Server certificate validation using Root CA
- ECDHE key exchange
- AES-GCM encrypted messaging
- Forward secrecy
