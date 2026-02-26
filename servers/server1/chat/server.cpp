#include <iostream>
#include <thread>
#include <vector>
#include <netinet/in.h>
#include <unistd.h>
#include <openssl/pem.h>
#include <openssl/x509_vfy.h>
#include <nlohmann/json.hpp>
#include "crypto.h"

using json = nlohmann::json;
std::vector<unsigned char> AES_KEY;

// paths
const std::string SERVER_CERT = "../certs/server.crt";
const std::string INT_CA_CERT = "../certs/int_ca.crt";
const std::string ROOT_CERT  = "../trust_store/root.crt";

X509* load_cert(const std::string& path) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return nullptr;
    X509* c = PEM_read_X509(f, nullptr, nullptr, nullptr);
    fclose(f);
    return c;
}

bool verify_cert(X509* leaf, X509* intermediate) {
    X509_STORE* store = X509_STORE_new();
    X509* root = load_cert(ROOT_CERT);
    X509_STORE_add_cert(store, root);

    X509_STORE_CTX* ctx = X509_STORE_CTX_new();
    X509_STORE_CTX_init(ctx, store, leaf, nullptr);

    STACK_OF(X509)* chain = sk_X509_new_null();
    sk_X509_push(chain, intermediate);
    X509_STORE_CTX_set0_untrusted(ctx, chain);

    bool ok = (X509_verify_cert(ctx) == 1);

    X509_STORE_CTX_free(ctx);
    X509_STORE_free(store);
    X509_free(root);
    return ok;
}

void recv_loop(int sock) {
    while (true) {
        std::vector<unsigned char> buf;
        if (!recv_buf(sock, buf)) break;

        json j = json::parse(buf.begin(), buf.end());
        auto pt = aes_decrypt(j["data"], AES_KEY, j["iv"], j["tag"]);

        std::cout << "\nCLIENT: " << std::string(pt.begin(), pt.end())
                  << "\nYOU: ";
        std::cout.flush();
    }
}

void send_loop(int sock) {
    while (true) {
        std::string msg;
        std::getline(std::cin, msg);

        std::vector<unsigned char> iv, tag;
        auto ct = aes_encrypt(
            std::vector<unsigned char>(msg.begin(), msg.end()),
            AES_KEY, iv, tag
        );

        json j{{"iv", iv}, {"tag", tag}, {"data", ct}};
        std::string s = j.dump();
        send_buf(sock, std::vector<unsigned char>(s.begin(), s.end()));
    }
}

int main() {
    int sfd = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{AF_INET, htons(9000), INADDR_ANY};
    bind(sfd, (sockaddr*)&addr, sizeof(addr));
    listen(sfd, 5);

    std::cout << "[1] TCP server listening...\n";
    int cfd = accept(sfd, nullptr, nullptr);
    std::cout << "[1] TCP connection established\n";

    // -------- PHASE 2: CERTIFICATE AUTH --------
    std::cout << "[2] Exchanging and verifying certificates...\n";

    X509* srv = load_cert(SERVER_CERT);
    X509* intca = load_cert(INT_CA_CERT);

    int l1 = i2d_X509(srv, nullptr);
    int l2 = i2d_X509(intca, nullptr);
    std::vector<unsigned char> b1(l1), b2(l2);
    unsigned char* p1 = b1.data(); i2d_X509(srv, &p1);
    unsigned char* p2 = b2.data(); i2d_X509(intca, &p2);

    send_buf(cfd, b1);
    send_buf(cfd, b2);

    std::vector<unsigned char> cli_der;
    recv_buf(cfd, cli_der);
    const unsigned char* pc = cli_der.data();
    X509* cli = d2i_X509(nullptr, &pc, cli_der.size());

    if (!verify_cert(cli, intca)) {
        std::cerr << "Client certificate verification FAILED\n";
        close(cfd); return 1;
    }

    std::cout << "[2] Certificate verification successful\n";

    // -------- PHASE 3: ECDHE --------
    std::cout << "[3] Performing ECDHE...\n";
    EVP_PKEY* skey = nullptr;
    auto spub = ecdhe_generate_pubkey(&skey);
    send_buf(cfd, spub);

    std::vector<unsigned char> cpub;
    recv_buf(cfd, cpub);

    auto secret = ecdhe_compute_secret(skey, cpub);
    AES_KEY = derive_aes_key(secret);
    EVP_PKEY_free(skey);

    std::cout << "[3] Session key established\n";
    std::cout << "----- Secure encrypted chat started -----\nYOU: ";

    std::thread r(recv_loop, cfd);
    std::thread s(send_loop, cfd);
    r.join(); s.join();
}
