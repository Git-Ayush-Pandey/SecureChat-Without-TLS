#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/evp.h>
#include <openssl/err.h>

#include <iostream>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <sstream>

#define ROOT_KEY   "../root_ca/root_private.key"
#define ROOT_CERT  "../root_ca/root_certificate.crt"
#define ISSUED_DIR "../root_ca/issued_certs/"

void die(const char* msg) {
    std::cerr << msg << std::endl;
    ERR_print_errors_fp(stderr);
    exit(1);
}

std::string generate_cert_filename() {
    std::time_t now = std::time(nullptr);
    std::stringstream ss;
    ss << ISSUED_DIR << "intermediate_ca_" << now << ".crt";
    return ss.str();
}

int main(int argc, char* argv[]) {

    if (argc != 3) {
        std::cerr << "Usage: root_ca_signer <csr_file> <output_cert>\n";
        return 1;
    }

    const char* csr_file  = argv[1];
    const char* cert_file = argv[2];

    OpenSSL_add_all_algorithms();
    ERR_load_crypto_strings();

    FILE* fp = fopen(ROOT_KEY, "r");
    if (!fp) die("Cannot open root_private.key");

    EVP_PKEY* root_key = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!root_key) die("Failed to load root private key");

    fp = fopen(ROOT_CERT, "r");
    if (!fp) die("Cannot open root_certificate.crt");

    X509* root_cert = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!root_cert) die("Failed to load root certificate");

    fp = fopen(csr_file, "r");
    if (!fp) die("Cannot open CSR file");

    X509_REQ* csr = PEM_read_X509_REQ(fp, nullptr, nullptr, nullptr);
    fclose(fp);
    if (!csr) die("Failed to read CSR");

    EVP_PKEY* csr_pubkey = X509_REQ_get_pubkey(csr);
    if (!csr_pubkey) die("CSR has no public key");

    if (X509_REQ_verify(csr, csr_pubkey) <= 0)
        die("CSR signature verification failed");

    X509* cert = X509_new();
    if (!cert) die("Failed to create certificate");

    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), (long)std::time(nullptr));

    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 60L * 60 * 24 * 365 * 5);

    X509_set_subject_name(cert, X509_REQ_get_subject_name(csr));
    X509_set_issuer_name(cert, X509_get_subject_name(root_cert));
    X509_set_pubkey(cert, csr_pubkey);

    X509V3_CTX ctx;
    X509V3_set_ctx(&ctx, root_cert, cert, nullptr, nullptr, 0);

    X509_EXTENSION* ext;

    ext = X509V3_EXT_conf_nid(nullptr, &ctx,
                             NID_basic_constraints,
                             (char*)"CA:TRUE");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    ext = X509V3_EXT_conf_nid(nullptr, &ctx,
                             NID_key_usage,
                             (char*)"keyCertSign,cRLSign");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    if (!X509_sign(cert, root_key, EVP_sha256()))
        die("Certificate signing failed");

    fp = fopen(cert_file, "w");
    if (!fp) die("Cannot write output certificate");

    PEM_write_X509(fp, cert);
    fclose(fp);

    std::string stored_cert = generate_cert_filename();
    fp = fopen(stored_cert.c_str(), "w");
    if (fp) {
        PEM_write_X509(fp, cert);
        fclose(fp);
    }

    EVP_PKEY_free(csr_pubkey);
    EVP_PKEY_free(root_key);
    X509_free(cert);
    X509_free(root_cert);
    X509_REQ_free(csr);

    EVP_cleanup();
    ERR_free_strings();

    std::cout << "Root CA: Intermediate CA certificate signed and stored successfully\n";
    return 0;
}
