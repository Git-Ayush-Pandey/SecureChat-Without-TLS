#include <openssl/evp.h>
#include <openssl/x509.h>
#include <openssl/pem.h>
#include <openssl/err.h>

#include <iostream>

/* ---------- Error handling ---------- */
void handle_errors(const char* msg) {
    std::cerr << "[ERROR] " << msg << "\n";
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

/* ---------- Generate RSA key (OpenSSL 3.x safe) ---------- */
EVP_PKEY* generate_rsa_key(int bits) {
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx) handle_errors("EVP_PKEY_CTX_new_id");

    if (EVP_PKEY_keygen_init(ctx) <= 0)
        handle_errors("EVP_PKEY_keygen_init");

    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0)
        handle_errors("EVP_PKEY_CTX_set_rsa_keygen_bits");

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0)
        handle_errors("EVP_PKEY_keygen");

    EVP_PKEY_CTX_free(ctx);
    return pkey;
}

/* ---------- Create CSR ---------- */
X509_REQ* create_intermediate_csr(EVP_PKEY* key) {
    X509_REQ* req = X509_REQ_new();
    if (!req) handle_errors("X509_REQ_new");

    X509_REQ_set_version(req, 0);
    X509_REQ_set_pubkey(req, key);

    X509_NAME* name = X509_NAME_new();
    X509_NAME_add_entry_by_txt(name, "C", MBSTRING_ASC,
                               (unsigned char*)"IN", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC,
                               (unsigned char*)"IS-SECURE-CHAT", -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
                               (unsigned char*)"INT-CA-1", -1, -1, 0);

    X509_REQ_set_subject_name(req, name);
    X509_NAME_free(name);

    if (!X509_REQ_sign(req, key, EVP_sha256()))
        handle_errors("X509_REQ_sign");

    return req;
}

/* ---------- Save private key ---------- */
void save_key(EVP_PKEY* key, const char* path) {
    FILE* f = fopen(path, "wb");
    if (!f) handle_errors("fopen key");

    PEM_write_PrivateKey(f, key, nullptr, nullptr, 0, nullptr, nullptr);
    fclose(f);
}

/* ---------- Save CSR ---------- */
void save_csr(X509_REQ* req, const char* path) {
    FILE* f = fopen(path, "wb");
    if (!f) handle_errors("fopen csr");

    PEM_write_X509_REQ(f, req);
    fclose(f);
}

/* ---------- MAIN ---------- */
int main() {
    OpenSSL_add_all_algorithms();

    /* Generate Intermediate CA key */
    EVP_PKEY* int_key = generate_rsa_key(3072);

    /* Generate CSR */
    X509_REQ* csr = create_intermediate_csr(int_key);

    /* Save files */
    save_key(int_key, "int_ca.key");
    save_csr(csr, "int_ca.csr");

    std::cout << "[+] Intermediate CA CSR generated\n";
    std::cout << "    int_ca.key\n";
    std::cout << "    int_ca.csr\n";

    EVP_PKEY_free(int_key);
    X509_REQ_free(csr);

    return 0;
}
