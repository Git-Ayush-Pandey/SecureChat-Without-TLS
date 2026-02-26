# Server 1

This directory represents a **secure multi-client chat server**.

The server:
- Owns its own key pair and certificate
- Verifies client certificates
- Establishes encrypted sessions with multiple clients

---

## 📁 Directory Structure

### `certs/`
- `server.key` → Server private key
- `server.csr` → CSR
- `server.crt` → Signed certificate
- `int_ca.crt` → Intermediate CA certificate
- `server_csr.cpp` → CSR generator
- `server_csr` → Compiled CSR generator
- `req_cert.cpp` → Certificate request logic
- `request_certificate` → Compiled request tool

---

### `trust_store/`
- `root.crt` → Trusted Root CA

---

### `chat/`
- `server.cpp` → Multi-client TCP server
- `crypto.cpp` → Cryptographic primitives
- `crypto.h` → Crypto declarations
- `server` → Compiled server binary

---

## ▶️ How to Run

1. Generate key + CSR
```
cd certs
./server_csr
```

2. Request certificate
```
./request_certificate
```

3. Start server
```
cd ../chat
./server
```
