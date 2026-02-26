#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#include <iostream>
#include <fstream>
#include <string>

#define INT_CA_DIR "/home/client/Desktop/assignment-1/intermediate_cas/int_ca1"

void die(const char* msg) {
    std::cerr << "[ENTITY-CA ERROR] " << msg << "\n";
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

/* ---------- Serial handling ---------- */
long get_next_serial() {
    std::ifstream in(INT_CA_DIR "/serial.txt");
    long s;
    in >> s;
    in.close();

    std::ofstream out(INT_CA_DIR "/serial.txt");
    out << s + 1;
    out.close();

    return s;
}

/* ---------- Verify CSR ---------- */
bool verify_csr(X509_REQ* csr) {
    EVP_PKEY* pk = X509_REQ_get_pubkey(csr);
    bool ok = X509_REQ_verify(csr, pk);
    EVP_PKEY_free(pk);
    return ok;
}

/* ---------- Policy ---------- */
std::string get_cn(X509_REQ* csr) {
    char cn[256];
    X509_NAME* subj = X509_REQ_get_subject_name(csr);
    X509_NAME_get_text_by_NID(subj, NID_commonName, cn, sizeof(cn));
    return std::string(cn);
}

/* ---------- Sign CSR ---------- */
X509* sign_entity_csr(X509_REQ* csr, const std::string& cn) {
    FILE* f;

    f = fopen(INT_CA_DIR "/int_ca.crt", "rb");
    if (!f) die("Open Intermediate CA cert");
    X509* ca_cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);

    f = fopen(INT_CA_DIR "/int_ca.key", "rb");
    if (!f) die("Open Intermediate CA key");
    EVP_PKEY* ca_key = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    fclose(f);

    X509* cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), get_next_serial());

    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 365L * 24 * 60 * 60);

    X509_set_subject_name(cert, X509_REQ_get_subject_name(csr));
    X509_set_issuer_name(cert, X509_get_subject_name(ca_cert));

    EVP_PKEY* pub = X509_REQ_get_pubkey(csr);
    X509_set_pubkey(cert, pub);
    EVP_PKEY_free(pub);

    /* End-entity extensions */
    X509_EXTENSION* ext;

    ext = X509V3_EXT_conf_nid(
        nullptr, nullptr,
        NID_basic_constraints,
        (char*)"critical,CA:FALSE"
    );
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    ext = X509V3_EXT_conf_nid(
        nullptr, nullptr,
        NID_key_usage,
        (char*)"critical,digitalSignature,keyEncipherment"
    );
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    if (!X509_sign(cert, ca_key, EVP_sha256()))
        die("Signing failed");

    /* Store issued cert */
    std::string out_path =
        std::string(INT_CA_DIR) + "/issued_certs/" + cn + ".crt";

    f = fopen(out_path.c_str(), "wb");
    PEM_write_X509(f, cert);
    fclose(f);

    /* Update index */
    std::ofstream idx(INT_CA_DIR "/index.txt", std::ios::app);
    idx << "V\t" << cn << "\n";
    idx.close();

    EVP_PKEY_free(ca_key);
    X509_free(ca_cert);

    return cert;
}

/* ---------- MAIN ---------- */
int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Usage: entity_reg <csr> <output_cert>\n";
        return 1;
    }

    FILE* f = fopen(argv[1], "rb");
    if (!f) die("Open CSR");

    X509_REQ* csr = PEM_read_X509_REQ(f, nullptr, nullptr, nullptr);
    fclose(f);

    if (!verify_csr(csr))
        die("CSR verification failed");

    std::string cn = get_cn(csr);

    if (cn.find("SERVER") != 0 && cn.find("CLIENT") != 0)
        die("Entity policy violation");

    X509* cert = sign_entity_csr(csr, cn);

    f = fopen(argv[2], "wb");
    PEM_write_X509(f, cert);
    fclose(f);

    std::cout << "[ENTITY-CA] Certificate issued for " << cn << "\n";

    X509_free(cert);
    X509_REQ_free(csr);
    return 0;
}
