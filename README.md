# Secure Chat Application (Custom PKI + ECDHE)

This repository contains a **secure chat application** developed as part of an academic assignment.
The system implements **TLS-like security features without using TLS or any standard key-exchange protocol**.

Instead, it uses:
- A **custom Public Key Infrastructure (PKI)**
- **Certificate-based authentication**
- **ECDHE key exchange** for forward secrecy
- **AES-GCM** for encrypted communication
- A **multi-client TCP server**

---

## 📁 Project Structure

```
assignment-1/
├── ca_services/          # CA registration & entity registration services
├── roots/                # Root Certificate Authority
├── intermediate_cas/     # Intermediate Certificate Authorities
├── servers/              # Secure chat servers
├── clients/              # Chat clients
```

Each directory contains its own `README.md` explaining its internal design and usage.

---

## 🔐 Security Architecture

```
Root CA
   ↓
Intermediate CA
   ↓
Server / Clients
```

- **Root CA**
  - Self-signed
  - Trust anchor
  - Signs Intermediate CA certificates

- **Intermediate CA**
  - Signed by Root CA
  - Issues certificates to servers and clients
  - Maintains certificate index and serial numbers

- **Server & Clients**
  - Own private keys and certificates
  - Verify certificate chains up to Root CA
  - Establish encrypted sessions

---

## 🔁 Certificate Lifecycle

1. Entity generates a **private key** and **CSR**
2. CSR is sent to **CA Services**
3. Policy and signature are verified
4. Certificate is signed by appropriate CA
5. Certificate is returned and stored
6. CA index and serial files are updated

---

## 🤝 Secure Handshake Protocol

The custom handshake follows a TLS-like flow:

1. **TCP connection established**
2. **Certificate exchange**
   - Server sends its certificate + Intermediate CA certificate
   - Client verifies chain using Root CA
   - Client sends its certificate
   - Server verifies client certificate
3. **ECDHE key exchange**
   - Ephemeral EC key pairs generated
   - Shared secret derived independently
4. **Session key derivation**
   - Shared secret hashed to produce AES key
5. **Encrypted chat**
   - Messages encrypted using AES-GCM
   - Integrity and confidentiality ensured

---

## 💬 Chat System

- TCP-based communication
- **Thread-per-client server model**
- Multiple clients can connect simultaneously
- Each client has:
  - Independent authentication
  - Independent session key
  - Encrypted communication channel

---

## 🚫 What Is NOT Used

- ❌ TLS / SSL sockets
- ❌ OpenSSL high-level TLS APIs
- ❌ Pre-shared keys

All security logic is **explicitly implemented in code**.

---

## ▶️ How to Run (High-Level)

1. Initialize Root CA
2. Register Intermediate CA
3. Issue certificates to server and clients
4. Start server
5. Start one or more clients
6. Begin secure encrypted chat

Detailed commands are available in subdirectory READMEs.

---

## 🎓 Academic Relevance

This project demonstrates:
- Practical PKI implementation
- Certificate chain validation
- Secure key exchange design
- Forward secrecy
- Real-world secure system design concepts

---

## 👨‍💻 Author

Developed as part of a Secure Communication / Information Security assignment.
