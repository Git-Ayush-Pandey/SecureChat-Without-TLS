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
    if (len == 0 || len > MAX_FRAME) exit(1);
    std::vector<unsigned char> v(len);
    recv_all(s, v.data(), len);
    return v;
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

int main() {
    OpenSSL_add_all_algorithms();

    int s = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(PORT);
    addr.sin_addr.s_addr = INADDR_ANY;

    bind(s, (sockaddr*)&addr, sizeof(addr));
    listen(s, 1);

    std::cout << "[Server] Waiting on port " << PORT << "...\n";
    int c = accept(s, nullptr, nullptr);

    recv_vec(c);

    auto client_cert = recv_vec(c);
    std::ofstream("client.crt", std::ios::binary)
        .write((char*)client_cert.data(), client_cert.size());

    if (!verify_certificate_chain(
            "client.crt",
            "../trusted_intermediates/intermediate_ca.crt",
            "../trusted_roots/root_certificate.crt")) {
        send_vec(c, {'F','A','I','L'});
        return 0;
    }

    send_vec(c, {'C','E','R','T','_','O','K'});

    std::ifstream f("../certificate/peer.crt", std::ios::binary);
    std::vector<unsigned char> cert(
        (std::istreambuf_iterator<char>(f)), {});
    send_vec(c, cert);

    recv_vec(c); send_vec(c, {'R','E','A','D','Y'});
    std::cout << "[Server] Handshake complete\n";

    auto enc = recv_vec(c);

    FILE* fp = fopen("../certificate/peer_private.key", "r");
    EVP_PKEY* priv = PEM_read_PrivateKey(fp, nullptr, nullptr, nullptr);

    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    EVP_PKEY_decrypt_init(ctx);

    size_t outlen;
    EVP_PKEY_decrypt(ctx, nullptr, &outlen, enc.data(), enc.size());
    std::vector<unsigned char> session_key(outlen);
    EVP_PKEY_decrypt(ctx, session_key.data(), &outlen,
                     enc.data(), enc.size());

    std::cout << "[Server] Session key established\n";

    while (true) {
        auto iv  = recv_vec(c);
        auto tag = recv_vec(c);
        auto ct  = recv_vec(c);

        std::string msg = aes_decrypt(ct, session_key, iv, tag);
        std::cout << "[Client] " << msg << std::endl;

        std::string reply;
        std::cout << "You: ";
        std::getline(std::cin, reply);

        std::vector<unsigned char> riv, rtag, rct;
        aes_encrypt(reply, session_key, riv, rtag, rct);

        send_vec(c, riv);
        send_vec(c, rtag);
        send_vec(c, rct);

        if (msg == "EXIT" || reply == "EXIT") break;
    }

    close(c);
    close(s);
}
