#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/err.h>

#include <iostream>
#include <cstdlib>
#include <cstdio>

void die() {
    ERR_print_errors_fp(stderr);
    exit(1);
}

int main(int argc, char* argv[]) {

    if (argc != 3) {
        std::cerr << "Usage: ca_reg_server <csr> <out_cert>\n";
        return 1;
    }

    const char* csr_path = argv[1];
    const char* out_cert = argv[2];

    FILE* fp = fopen(csr_path, "r");
    if (!fp) {
        perror("Unable to open CSR");
        return 1;
    }

    X509_REQ* csr = PEM_read_X509_REQ(fp, nullptr, nullptr, nullptr);
    fclose(fp);

    if (!csr) die();

    EVP_PKEY* key = X509_REQ_get_pubkey(csr);
    if (!key) die();

    if (!X509_REQ_verify(csr, key)) {
        std::cerr << "CSR signature verification failed\n";
        return 1;
    }

    if (EVP_PKEY_bits(key) < 2048) {
        std::cerr << "Key too weak\n";
        return 1;
    }

    EVP_PKEY_free(key);
    X509_REQ_free(csr);

    std::string cmd =
        "../root_ca/root_ca_signer " +
        std::string(csr_path) + " " +
        std::string(out_cert);

    int ret = system(cmd.c_str());
    if (ret != 0) {
        std::cerr << "Root CA signing failed\n";
        return 1;
    }

    std::cout << "Intermediate CA certificate issued successfully\n";
    return 0;
}
