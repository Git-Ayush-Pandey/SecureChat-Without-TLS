# CA Services

This directory implements **Certificate Authority (CA) services** for the system.
It acts as a **registration and validation layer** between entities and CAs.

The CA services do NOT use TLS or any standard protocol.
All logic is custom-built using OpenSSL primitives.

---

## 📌 Files

### `ca_reg.cpp`
- Handles **Intermediate CA registration**
- Accepts CSR from an Intermediate CA
- Applies CA policy rules
- Forwards valid CSR to Root CA for signing
- Receives signed certificate
- Stores signed certificate and updates CA index

### `ca_reg`
- Compiled executable of `ca_reg.cpp`
- Run by Intermediate CA during registration

---

### `entity_reg.cpp`
- Handles **end-entity registration** (clients / servers)
- Accepts CSR from entities
- Forwards CSR to Intermediate CA
- Receives signed certificate
- Returns certificate to entity

### `entity_reg`
- Compiled executable of `entity_reg.cpp`

---

## 🔁 Workflow

1. Entity or Intermediate CA generates:
   - Private key
   - CSR
2. CSR is sent to CA Services
3. CA Services:
   - Verifies CSR signature
   - Enforces policy
   - Routes CSR to correct CA
4. Signed certificate is returned and stored

---

## 🔐 Security Notes

- No TLS is used
- Certificate verification uses OpenSSL X509 APIs
- Policy enforcement is explicit in code
