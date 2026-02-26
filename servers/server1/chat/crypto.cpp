#include "crypto.h"
#include <arpa/inet.h>
#include <unistd.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <cstring>

// ---------- Socket helpers ----------
bool send_buf(int sock, const std::vector<unsigned char>& buf) {
    uint32_t len = htonl(buf.size());
    if (send(sock, &len, sizeof(len), 0) != sizeof(len)) return false;
    if (!buf.empty() && send(sock, buf.data(), buf.size(), 0) != (ssize_t)buf.size())
        return false;
    return true;
}

bool recv_buf(int sock, std::vector<unsigned char>& buf) {
    uint32_t len_n;
    if (recv(sock, &len_n, sizeof(len_n), MSG_WAITALL) != sizeof(len_n)) return false;
    uint32_t len = ntohl(len_n);
    buf.assign(len, 0);
    if (len && recv(sock, buf.data(), len, MSG_WAITALL) != (ssize_t)len) return false;
    return true;
}

// ---------- ECDHE ----------
std::vector<unsigned char> ecdhe_generate_pubkey(EVP_PKEY** keypair) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nullptr);
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1);
    EVP_PKEY_keygen(ctx, keypair);
    EVP_PKEY_CTX_free(ctx);

    int len = i2d_PUBKEY(*keypair, nullptr);
    std::vector<unsigned char> pub(len);
    unsigned char* p = pub.data();
    i2d_PUBKEY(*keypair, &p);
    return pub;
}

std::vector<unsigned char> ecdhe_compute_secret(
    EVP_PKEY* my_key,
    const std::vector<unsigned char>& peer_pubkey
) {
    const unsigned char* p = peer_pubkey.data();
    EVP_PKEY* peer = d2i_PUBKEY(nullptr, &p, peer_pubkey.size());

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(my_key, nullptr);
    EVP_PKEY_derive_init(ctx);
    EVP_PKEY_derive_set_peer(ctx, peer);

    size_t len;
    EVP_PKEY_derive(ctx, nullptr, &len);
    std::vector<unsigned char> secret(len);
    EVP_PKEY_derive(ctx, secret.data(), &len);

    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(peer);
    return secret;
}

// ---------- KDF ----------
std::vector<unsigned char> derive_aes_key(
    const std::vector<unsigned char>& secret
) {
    std::vector<unsigned char> key(32);
    SHA256(secret.data(), secret.size(), key.data());
    return key;
}

// ---------- AES-GCM ----------
std::vector<unsigned char> aes_encrypt(
    const std::vector<unsigned char>& plaintext,
    const std::vector<unsigned char>& key,
    std::vector<unsigned char>& iv,
    std::vector<unsigned char>& tag
) {
    iv.resize(12);
    RAND_bytes(iv.data(), iv.size());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

    std::vector<unsigned char> ciphertext(plaintext.size());
    int len;
    EVP_EncryptUpdate(ctx, ciphertext.data(), &len,
                      plaintext.data(), plaintext.size());

    EVP_EncryptFinal_ex(ctx, nullptr, &len);

    tag.resize(16);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag.data());
    EVP_CIPHER_CTX_free(ctx);

    return ciphertext;
}

std::vector<unsigned char> aes_decrypt(
    const std::vector<unsigned char>& ciphertext,
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& tag
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

    std::vector<unsigned char> plaintext(ciphertext.size());
    int len;
    EVP_DecryptUpdate(ctx, plaintext.data(), &len,
                      ciphertext.data(), ciphertext.size());

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void*)tag.data());
    int ret = EVP_DecryptFinal_ex(ctx, nullptr, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0) return {};
    return plaintext;
}
