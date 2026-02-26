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

const std::string CLIENT_CERT = "../certs/client.crt";
const std::string ROOT_CERT   = "../trust_store/root.crt";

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

        std::cout << "\nSERVER: " << std::string(pt.begin(), pt.end())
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
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{AF_INET, htons(9000), INADDR_ANY};
    connect(sock, (sockaddr*)&addr, sizeof(addr));

    std::cout << "[1] TCP connection established\n";
    std::cout << "[2] Receiving and verifying server certificates...\n";

    std::vector<unsigned char> sder, ider;
    recv_buf(sock, sder);
    recv_buf(sock, ider);

    const unsigned char* ps = sder.data();
    const unsigned char* pi = ider.data();
    X509* srv = d2i_X509(nullptr, &ps, sder.size());
    X509* intca = d2i_X509(nullptr, &pi, ider.size());

    if (!verify_cert(srv, intca)) {
        std::cerr << "Server certificate verification FAILED\n";
        close(sock); return 1;
    }

    X509* cli = load_cert(CLIENT_CERT);
    int l = i2d_X509(cli, nullptr);
    std::vector<unsigned char> b(l);
    unsigned char* p = b.data(); i2d_X509(cli, &p);
    send_buf(sock, b);

    std::cout << "[2] Certificate verification successful\n";

    // -------- ECDHE --------
    std::cout << "[3] Performing ECDHE...\n";
    std::vector<unsigned char> spub;
    recv_buf(sock, spub);

    EVP_PKEY* ckey = nullptr;
    auto cpub = ecdhe_generate_pubkey(&ckey);
    send_buf(sock, cpub);

    auto secret = ecdhe_compute_secret(ckey, spub);
    AES_KEY = derive_aes_key(secret);
    EVP_PKEY_free(ckey);

    std::cout << "[3] Session key established\n";
    std::cout << "----- Secure encrypted chat started -----\nYOU: ";

    std::thread r(recv_loop, sock);
    std::thread s(send_loop, sock);
    r.join(); s.join();
}
