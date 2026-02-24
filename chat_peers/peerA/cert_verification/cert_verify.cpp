#include "cert_verify.h"

#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <openssl/err.h>

#include <iostream>

bool verify_certificate_chain(
    const std::string& peer_cert_path,
    const std::string& intermediate_cert_path,
    const std::string& trusted_root_cert_path
) {
    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();

    FILE* fp = nullptr;

    fp = fopen(peer_cert_path.c_str(), "r");
    if (!fp) {
        std::cerr << "Cannot open peer certificate\n";
        return false;
    }
    X509* peer_cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!peer_cert) return false;

    fp = fopen(intermediate_cert_path.c_str(), "r");
    if (!fp) {
        std::cerr << "Cannot open intermediate certificate\n";
        X509_free(peer_cert);
        return false;
    }
    X509* intermediate_cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!intermediate_cert) return false;

    fp = fopen(trusted_root_cert_path.c_str(), "r");
    if (!fp) {
        std::cerr << "Cannot open root certificate\n";
        X509_free(peer_cert);
        X509_free(intermediate_cert);
        return false;
    }
    X509* root_cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!root_cert) return false;

    X509_STORE* store = X509_STORE_new();
    if (!store) return false;

    X509_STORE_add_cert(store, root_cert);

    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    if (!ctx) return false;

    STACK_OF(X509)* chain = sk_X509_new_null();
    sk_X509_push(chain, intermediate_cert);

    if (X509_STORE_CTX_init(ctx, store, peer_cert, chain) != 1) {
        std::cerr << "Store context init failed\n";
        return false;
    }

    int ret = X509_verify_cert(ctx);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(peer_cert);
    X509_free(intermediate_cert);
    X509_free(root_cert);
    sk_X509_free(chain);

    return (ret == 1);
}
