#include <cstdlib>
#include <iostream>

int main() {
    std::cout << "[Peer] Requesting certificate from Intermediate CA...\n";

    int ret = system(
        "../../../end_entity_service/ee_reg_server "
        "peer.csr peer.crt"
    );

    if (ret != 0) {
        std::cerr << "[Peer] Certificate request failed\n";
        return 1;
    }

    std::cout << "[Peer] Certificate received successfully (peer.crt)\n";
    return 0;
}
