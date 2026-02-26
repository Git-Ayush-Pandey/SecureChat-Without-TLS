# Intermediate CA 1

This directory implements an **Intermediate Certificate Authority**.

It is signed by the Root CA and is responsible for:
- Issuing certificates to servers
- Issuing certificates to clients
- Maintaining certificate records

---

## 📌 Files

### `int_ca.key`
- Intermediate CA private key

### `int_ca.csr`
- CSR sent to Root CA

### `int_ca.crt`
- Certificate signed by Root CA

### `int_ca_csr.cpp`
- Generates Intermediate CA key + CSR

### `int_ca_csr`
- Compiled CSR generator

---

### `req_cert.cpp`
- Sends CSR to CA Services

### `request_certificate`
- Compiled request tool

---

### `issued_certs/`
- Stores all certificates issued by this CA
  - `CLIENT-1.crt`
  - `CLIENT-2.crt`
  - `SERVER-1.crt`

---

### `serial.txt`
- Maintains serial numbers for issued certificates

### `index.txt`
- Tracks issued certificates (validity, subject)

---

## ▶️ Setup Flow

1. Generate key + CSR
2. Send CSR to CA Services
3. Receive signed certificate from Root CA
4. Start issuing certificates to entities

---

## 🔐 Security Properties

- Enforces CA policies
- Sets CA:TRUE constraints
- Uses OpenSSL X509 signing
