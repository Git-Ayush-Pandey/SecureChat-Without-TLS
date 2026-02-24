# Custom PKI Based Secure Peer-to-Peer Chat Application

## 📌 Project Overview
This project implements a **secure peer-to-peer chat application** using a **custom-built Public Key Infrastructure (PKI)**.  
The system does **NOT** rely on TLS or any existing key-exchange protocol. Instead, it demonstrates how secure communication can be built from first principles using OpenSSL cryptographic primitives.

The project fulfills all requirements of the practical lab assignment and closely mirrors real-world secure communication systems.

---

## 🏗️ System Architecture

### Trust Hierarchy
```
Root CA
   └── Intermediate CA
         └── Chat Peers (Peer A, Peer B)
```

### Main Components
- **Root Certificate Authority**
- **Intermediate Certificate Authority**
- **CA Registration Service**
- **End Entity Registration Service**
- **Chat Peers (Peer A & Peer B)**
- **Certificate Verification Module**
- **Custom Handshake & Key Exchange Protocol**
- **Encrypted Chat Engine**

---

## 🔐 Cryptographic Design

| Purpose | Algorithm |
|------|---------|
| Key Pairs | RSA 2048 |
| Certificate Signing | SHA-256 |
| Session Key Encryption | RSA |
| Message Encryption | AES-256-GCM |
| Integrity & Authentication | GCM Tag |

All cryptographic operations are implemented using **OpenSSL EVP APIs**.

---

## 📁 Project Directory Structure

```
IS-Project_1/
├── root_ca/
├── intermediate_ca/
├── ca_registration_service/
├── end_entity_service/
└── chat_peers/
    ├── peerA/
    └── peerB/
```

Each peer contains:
- `certificate/` – private key, CSR, certificate
- `trusted_roots/` – trusted root CA
- `trusted_intermediates/` – trusted intermediate CA
- `cert_verification/` – certificate validation logic
- `chat/` – TCP, handshake, encrypted chat code

---

## 🧾 Certificate Lifecycle

### 1️⃣ Root CA
- Generates its own key pair
- Self-signs root certificate
- Signs Intermediate CA certificates
- Stores issued certificates

### 2️⃣ Intermediate CA
- Receives certificate from Root CA
- Signs peer certificates
- Stores issued peer certificates

### 3️⃣ End Entities (Peers)
- Generate key pair
- Create CSR
- CSR validated by End Entity Service
- Certificate issued by Intermediate CA

All certificate exchanges are **fully automated**.

---

## 🔄 Custom Handshake Protocol

### Step-by-Step Flow
1. TCP connection established
2. Client sends HELLO
3. Certificate exchange (mutual)
4. Certificate chain validation:
   ```
   Peer → Intermediate CA → Root CA
   ```
5. Handshake confirmation
6. Session key exchange
7. Secure chat begins

If verification fails at any stage, the connection is terminated.

---

## 🔑 Session Key Exchange
- Client generates random session key
- Encrypts it using server’s public key
- Server decrypts using its private key
- Session key never sent in plaintext

---

## 🔐 Encrypted Chat
- Messages encrypted using AES-256-GCM
- Each message uses:
  - Fresh IV
  - Authentication tag
- Ensures confidentiality + integrity
- Connection remains alive until `EXIT` message

---

## 🔚 Connection Termination
- Graceful termination using encrypted `EXIT` message
- Both peers close TCP sockets cleanly
- No abrupt termination required

---

## ✅ Features Achieved
- Custom PKI implementation
- Certificate chain validation
- Mutual peer authentication
- Secure key exchange
- Encrypted peer-to-peer chat
- No TLS usage
- Realistic browser-like trust model

---

## ⚠️ Limitations
- No Perfect Forward Secrecy (can be added with ECDH)
- No certificate revocation (CRL/OCSP)
- Single-session communication

---

## 🚀 Future Improvements
- Add ECDH for PFS
- Implement CRL or OCSP
- Multi-peer group chat
- Persistent key storage
- GUI frontend

---

## 🎓 Academic Relevance
This project demonstrates:
- PKI fundamentals
- Cryptographic protocol design
- Network security
- Secure systems engineering

Suitable for:
- Information Security Labs
- Cryptography Courses
- Computer Networks Projects
- Final Year / Capstone Projects

---

## 🏁 Conclusion
This project successfully builds a secure communication system from scratch using cryptographic primitives and custom protocols, closely simulating real-world secure systems while maintaining full academic integrity.

---
