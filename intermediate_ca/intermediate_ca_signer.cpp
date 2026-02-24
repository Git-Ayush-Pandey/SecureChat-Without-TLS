#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#include <iostream>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <string>

#define INT_KEY   "../../../intermediate_ca/intermediate_private.key"
#define INT_CERT  "../../../intermediate_ca/intermediate_ca.crt"
#define STORE     "../../../intermediate_ca/issued_certs/"

void die(const char* msg) {
    std::cerr << msg << std::endl;
    ERR_print_errors_fp(stderr);
    exit(1);
}

int main(int argc, char* argv[]) {

    if (argc != 3) {
        std::cerr << "Usage: intermediate_ca_signer <csr> <out_cert>\n";
        return 1;
    }

    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();

    FILE* fp = fopen(INT_KEY, "r");
    if (!fp) die("Cannot open intermediate private key");

    EVP_PKEY* ca_key = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!ca_key) die("Failed to load intermediate private key");

    fp = fopen(INT_CERT, "r");
    if (!fp) die("Cannot open intermediate CA certificate");

    X509* ca_cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!ca_cert) die("Failed to load intermediate CA certificate");

    fp = fopen(argv[1], "r");
    if (!fp) die("Cannot open CSR");

    X509_REQ* csr = PEM_read_X509_REQ(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!csr) die("Failed to read CSR");

    EVP_PKEY* pubkey = X509_REQ_get_pubkey(csr);
    if (!pubkey) die("CSR has no public key");

    if (X509_REQ_verify(csr, pubkey) <= 0)
        die("CSR verification failed");

    X509* cert = X509_new();
    if (!cert) die("Failed to create certificate");

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), (long)std::time(nullptr));

    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 31536000L); // 1 year

    X509_set_subject_name(cert, X509_REQ_get_subject_name(csr));
    X509_set_issuer_name(cert, X509_get_subject_name(ca_cert));
    X509_set_pubkey(cert, pubkey);

    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, ca_cert, cert, nullptr, nullptr, 0);

    X509_EXTENSION* ext;

    ext = X509V3_EXT_conf_nid(nullptr, &ctx,
                             NID_basic_constraints,
                             (char*)"CA:FALSE");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    ext = X509V3_EXT_conf_nid(nullptr, &ctx,
                             NID_key_usage,
                             (char*)"digitalSignature,keyEncipherment");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    if (!X509_sign(cert, ca_key, EVP_sha256()))
        die("Certificate signing failed");

    fp = fopen(argv[2], "w");
    if (!fp) die("Cannot write output certificate");

    PEM_write_X509(fp, cert);
    fclose(fp);

    std::string store_path =
        std::string(STORE) + "peer_" +
        std::to_string(std::time(nullptr)) + ".crt";

    fp = fopen(store_path.c_str(), "w");
    if (fp) {
        PEM_write_X509(fp, cert);
        fclose(fp);
    }

    EVP_PKEY_free(pubkey);
    EVP_PKEY_free(ca_key);
    X509_free(cert);
    X509_free(ca_cert);
    X509_REQ_free(csr);

    EVP_cleanup();
    ERR_free_strings();

    std::cout << "Intermediate CA: End-entity certificate signed\n";
    return 0;
}
