#include <arpa/inet.h>
#include <unistd.h>
#include <iostream>
#include <fstream>
#include <vector>

#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>

#include "../cert_verification/cert_verify.h"

#define PORT 5555
#define MAX_FRAME 65536
#define AES_IV_LEN 12
#define AES_TAG_LEN 16

bool send_all(int s, const void* d, size_t l) {
    const char* p = (const char*)d;
    while (l) {
        ssize_t n = send(s, p, l, 0);
        if (n <= 0) return false;
        p += n; l -= n;
    }
    return true;
}

bool recv_all(int s, void* d, size_t l) {
    char* p = (char*)d;
    while (l) {
        ssize_t n = recv(s, p, l, 0);
        if (n <= 0) return false;
        p += n; l -= n;
    }
    return true;
}

void send_vec(int s, const std::vector<unsigned char>& v) {
    uint32_t len = htonl(v.size());
    send_all(s, &len, sizeof(len));
    send_all(s, v.data(), v.size());
}

std::vector<unsigned char> recv_vec(int s) {
    uint32_t len;
    recv_all(s, &len, sizeof(len));
    len = ntohl(len);
    if (len == 0 || len > MAX_FRAME) {
        std::cerr << "[Client] Invalid frame size\n";
        exit(1);
    }
    std::vector<unsigned char> v(len);
    recv_all(s, v.data(), len);
    return v;
}

void aes_encrypt(
    const std::string& msg,
    const std::vector<unsigned char>& key,
    std::vector<unsigned char>& iv,
    std::vector<unsigned char>& tag,
    std::vector<unsigned char>& ct
) {
    iv.resize(AES_IV_LEN);
    RAND_bytes(iv.data(), iv.size());

    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

    ct.resize(msg.size());
    int len;
    EVP_EncryptUpdate(ctx, ct.data(), &len,
                      (unsigned char*)msg.data(), msg.size());

    tag.resize(AES_TAG_LEN);
    EVP_EncryptFinal_ex(ctx, nullptr, &len);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG,
                        AES_TAG_LEN, tag.data());

    EVP_CIPHER_CTX_free(ctx);
}

std::string aes_decrypt(
    const std::vector<unsigned char>& ct,
    const std::vector<unsigned char>& key,
    const std::vector<unsigned char>& iv,
    const std::vector<unsigned char>& tag
) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());

    std::vector<unsigned char> pt(ct.size());
    int len;
    EVP_DecryptUpdate(ctx, pt.data(), &len, ct.data(), ct.size());
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG,
                        AES_TAG_LEN, (void*)tag.data());
    EVP_DecryptFinal_ex(ctx, pt.data(), &len);

    EVP_CIPHER_CTX_free(ctx);
    return std::string(pt.begin(), pt.end());
}

int main() {
    OpenSSL_add_all_algorithms();

    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    connect(s, (sockaddr*)&addr, sizeof(addr));
    std::cout << "[Client] Connected\n";

    send_vec(s, {'H','E','L','L','O'});

    std::ifstream f("../certificate/peer.crt", std::ios::binary);
    std::vector<unsigned char> cert(
        (std::istreambuf_iterator<char>(f)), {});
    send_vec(s, cert);

    auto status = recv_vec(s);
    std::string status_str(status.begin(), status.end());
    if (status_str != "CERT_OK") {
        std::cerr << "[Client] Certificate rejected\n";
        return 0;
    }

    auto server_cert = recv_vec(s);
    std::ofstream("server.crt", std::ios::binary)
        .write((char*)server_cert.data(), server_cert.size());

    if (!verify_certificate_chain(
            "server.crt",
            "../trusted_intermediates/intermediate_ca.crt",
            "../trusted_roots/root_certificate.crt")) {
        std::cerr << "[Client] Certificate chain invalid\n";
        return 0;
    }

    send_vec(s, {'R','E','A','D','Y'});
    recv_vec(s);
    std::cout << "[Client] Handshake complete\n";

    std::vector<unsigned char> session_key(32);
    RAND_bytes(session_key.data(), session_key.size());

    FILE* fp = fopen("server.crt", "r");
    X509* sc = PEM_read_X509(fp, nullptr, nullptr, nullptr);
    EVP_PKEY* pub = X509_get_pubkey(sc);

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);

    size_t outlen;
    EVP_PKEY_encrypt(ctx, nullptr, &outlen,
                     session_key.data(), session_key.size());
    std::vector<unsigned char> enc(outlen);
    EVP_PKEY_encrypt(ctx, enc.data(), &outlen,
                     session_key.data(), session_key.size());

    send_vec(s, enc);
    std::cout << "[Client] Session key sent\n";

    while (true) {
        std::string msg;
        std::cout << "You: ";
        std::getline(std::cin, msg);

        std::vector<unsigned char> iv, tag, ct;
        aes_encrypt(msg, session_key, iv, tag, ct);

        send_vec(s, iv);
        send_vec(s, tag);
        send_vec(s, ct);

        if (msg == "EXIT") break;

        auto riv  = recv_vec(s);
        auto rtag = recv_vec(s);
        auto rct  = recv_vec(s);

        std::cout << "[Server] "
                  << aes_decrypt(rct, session_key, riv, rtag)
                  << std::endl;
    }

    close(s);
}
