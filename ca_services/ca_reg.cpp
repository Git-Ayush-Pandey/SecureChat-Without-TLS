#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/err.h>

#include <iostream>
#include <fstream>
#include <string>

#define ROOT_CA_DIR "/home/client/Desktop/assignment-1/roots/root_ca"

void die(const char* msg) {
    std::cerr << "[CA ERROR] " << msg << "\n";
    ERR_print_errors_fp(stderr);
    exit(EXIT_FAILURE);
}

/* ---------- Get next serial ---------- */
long get_next_serial() {
    std::ifstream in(std::string(ROOT_CA_DIR) + "/serial.txt");
    if (!in) die("Cannot open serial.txt");

    long s;
    in >> s;
    in.close();

    std::ofstream out(std::string(ROOT_CA_DIR) + "/serial.txt");
    out << s + 1;
    out.close();

    return s;
}

/* ---------- Verify CSR ---------- */
bool verify_csr(X509_REQ* csr) {
    EVP_PKEY* pk = X509_REQ_get_pubkey(csr);
    if (!pk) return false;

    bool ok = X509_REQ_verify(csr, pk);
    EVP_PKEY_free(pk);
    return ok;
}

/* ---------- Policy ---------- */
std::string get_common_name(X509_REQ* csr) {
    char cn[256];
    X509_NAME* subj = X509_REQ_get_subject_name(csr);
    X509_NAME_get_text_by_NID(subj, NID_commonName, cn, sizeof(cn));
    return std::string(cn);
}

/* ---------- Sign CSR ---------- */
X509* sign_csr(X509_REQ* csr, const std::string& cn) {
    FILE* f;

    f = fopen((std::string(ROOT_CA_DIR) + "/root.crt").c_str(), "rb");
    if (!f) die("Cannot open root.crt");
    X509* root_cert = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);

    f = fopen((std::string(ROOT_CA_DIR) + "/root.key").c_str(), "rb");
    if (!f) die("Cannot open root.key");
    EVP_PKEY* root_key = PEM_read_PrivateKey(f, nullptr, nullptr, nullptr);
    fclose(f);

    X509* cert = X509_new();
    X509_set_version(cert, 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert), get_next_serial());

    X509_gmtime_adj(X509_get_notBefore(cert), 0);
    X509_gmtime_adj(X509_get_notAfter(cert), 10L * 365 * 24 * 60 * 60);

    X509_set_subject_name(cert, X509_REQ_get_subject_name(csr));
    X509_set_issuer_name(cert, X509_get_subject_name(root_cert));

    EVP_PKEY* pub = X509_REQ_get_pubkey(csr);
    X509_set_pubkey(cert, pub);
    EVP_PKEY_free(pub);

    X509_EXTENSION* ext;

    ext = X509V3_EXT_conf_nid(nullptr, nullptr,
        NID_basic_constraints, (char*)"critical,CA:TRUE,pathlen:0");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    ext = X509V3_EXT_conf_nid(nullptr, nullptr,
        NID_key_usage, (char*)"critical,keyCertSign,cRLSign");
    X509_add_ext(cert, ext, -1);
    X509_EXTENSION_free(ext);

    if (!X509_sign(cert, root_key, EVP_sha256()))
        die("X509_sign failed");

    /* Store in root signed_certs */
    std::string out_path =
        std::string(ROOT_CA_DIR) + "/signed_certs/" + cn + ".crt";

    f = fopen(out_path.c_str(), "wb");
    PEM_write_X509(f, cert);
    fclose(f);

    /* Update index */
    std::ofstream idx(std::string(ROOT_CA_DIR) + "/index.txt", std::ios::app);
    idx << "V\t" << cn << "\n";
    idx.close();

    EVP_PKEY_free(root_key);
    X509_free(root_cert);

    return cert;
}

/* ---------- MAIN ---------- */
int main(int argc, char* argv[]) {
    if (argc != 3) {
        std::cerr << "Usage: ca_reg <csr> <output_cert>\n";
        return 1;
    }

    FILE* f = fopen(argv[1], "rb");
    if (!f) die("Cannot open CSR file");

    X509_REQ* csr = PEM_read_X509_REQ(f, nullptr, nullptr, nullptr);
    fclose(f);

    if (!csr) die("Invalid CSR");

    if (!verify_csr(csr)) die("CSR signature invalid");

    std::string cn = get_common_name(csr);

    if (cn.find("INT-CA") != 0)
        die("CSR rejected by policy");

    X509* cert = sign_csr(csr, cn);

    f = fopen(argv[2], "wb");
    PEM_write_X509(f, cert);
    fclose(f);

    std::cout << "[CA SERVICE] Certificate issued for " << cn << "\n";

    X509_free(cert);
    X509_REQ_free(csr);
    return 0;
}
