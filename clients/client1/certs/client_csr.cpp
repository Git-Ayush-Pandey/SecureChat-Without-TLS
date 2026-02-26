#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <iostream>

void die(const char* msg) {
    std::cerr << "[CLIENT-CSR ERROR] " << msg << "\n";
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

EVP_PKEY* generate_rsa_key(int bits) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) die("CTX");

    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits);

    EVP_PKEY* key = nullptr;
    EVP_PKEY_keygen(ctx, &key);
    EVP_PKEY_CTX_free(ctx);

    return key;
}

X509_REQ* create_csr(EVP_PKEY* key) {
    X509_REQ* req = X509_REQ_new();
    X509_REQ_set_version(req, 0);
    X509_REQ_set_pubkey(req, key);

    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC,
        (unsigned char*)"IN", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
        (unsigned char*)"SECURE-CHAT", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
        (unsigned char*)"CLIENT-1", -1, -1, 0);

    X509_REQ_set_subject_name(req, name);
    X509_NAME_free(name);

    X509_REQ_sign(req, key, EVP_sha256());
    return req;
}

int main() {
    EVP_PKEY* key = generate_rsa_key(2048);
    X509_REQ* csr = create_csr(key);

    FILE* f = fopen("client.key", "wb");
    PEM_write_PrivateKey(f, key, nullptr, nullptr, 0, nullptr, nullptr);
    fclose(f);

    f = fopen("client.csr", "wb");
    PEM_write_X509_REQ(f, csr);
    fclose(f);

    std::cout << "[CLIENT] CSR generated\n";

    EVP_PKEY_free(key);
    X509_REQ_free(csr);
    return 0;
}
