# INTERMEDIATE CERTIFICATE AUTHORITY (INT-CA-1)

This directory represents an Intermediate Certificate Authority.
The Intermediate CA acts as a bridge between the Root CA
and end entities (servers and clients).

--------------------------------------------------
1. Purpose of the Intermediate CA
--------------------------------------------------

The Intermediate CA is responsible for:
- Receiving trust from the Root CA
- Issuing certificates to servers and clients
- Reducing direct exposure of the Root CA private key

The Intermediate CA does NOT generate its own certificate.
Instead, it generates a CSR which is signed by the Root CA.

--------------------------------------------------
2. Role of int_ca_csr.cpp
--------------------------------------------------

The file `int_ca_csr.cpp` is responsible for generating
the Intermediate CA's cryptographic identity.

When executed, it performs the following actions:

1. Generates a 3072-bit RSA private key for the Intermediate CA
2. Creates a Certificate Signing Request (CSR)
3. Embeds identity information in the CSR:
   - Country
   - Organization
   - Common Name (INT-CA-1)
4. Signs the CSR using the Intermediate CA's private key

This file is intentionally retained to demonstrate
how the Intermediate CA credentials were generated.

--------------------------------------------------
3. Generated Files and Their Usage
--------------------------------------------------

After running `int_ca_csr.cpp`, the following files are created:

- int_ca.key
  Intermediate CA private key.
  This key is used later to sign certificates
  for servers and clients.

- int_ca.csr
  Certificate Signing Request sent to the Root CA.
  Contains the Intermediate CA public key and identity.
  The Root CA uses this CSR to generate the Intermediate CA certificate.

--------------------------------------------------
4. Certificate Issuance Workflow
--------------------------------------------------

1. Intermediate CA runs `int_ca_csr.cpp`
2. Intermediate CA sends `int_ca.csr` to Root CA
3. Root CA verifies and signs the CSR
4. Root CA generates `int_ca.crt`
5. Signed certificate is returned to the Intermediate CA
6. Intermediate CA becomes authorized to issue end-entity certificates

--------------------------------------------------
5. Security Properties
--------------------------------------------------

- The private key (int_ca.key) never leaves this directory
- The Root CA never has access to Intermediate CA private keys
- Certificate hierarchy enforces trust separation
- This design mimics real-world PKI infrastructures
