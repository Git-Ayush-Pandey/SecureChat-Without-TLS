#pragma once
#include <vector>
#include <string>
#include <openssl/evp.h>

// ---------- Socket helpers ----------
bool send_buf(int sock, const std::vector<unsigned char>& buf);
bool recv_buf(int sock, std::vector<unsigned char>& buf);

// ---------- ECDHE ----------
std::vector<unsigned char> ecdhe_generate_pubkey(EVP_PKEY** keypair);
std::vector<unsigned char> ecdhe_compute_secret(
    EVP_PKEY* my_key,
    const std::vector<unsigned char>& peer_pubkey
);

// ---------- KDF ----------
std::vector<unsigned char> derive_aes_key(
    const std::vector<unsigned char>& secret
);

// ---------- AES-GCM ----------
std::vector<unsigned char> aes_encrypt(
    const std::vector<unsigned char>& plaintext,
    const std::vector<unsigned char>& key,
    std::vector<unsigned char>& iv,
    std::vector<unsigned char>& tag
);

std::vector<unsigned char> aes_decrypt(
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& tag
);
