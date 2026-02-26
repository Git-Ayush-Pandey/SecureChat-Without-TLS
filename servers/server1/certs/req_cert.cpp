#include <cstdlib>
#include <iostream>

int main() {
    std::cout << "[SERVER] Requesting certificate...\n";

    int ret = system(
        "/home/client/Desktop/assignment-1/ca_services/entity_reg "
        "server.csr server.crt"
    );

    if (ret != 0) {
        std::cerr << "[SERVER] Certificate request failed\n";
        return 1;
    }

    std::cout << "[SERVER] Certificate received\n";
    return 0;
}
