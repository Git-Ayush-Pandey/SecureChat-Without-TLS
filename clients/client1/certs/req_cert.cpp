#include <cstdlib>
#include <iostream>

int main() {
    std::cout << "[CLIENT] Requesting certificate...\n";

    int ret = system(
        "/home/client/Desktop/assignment-1/ca_services/entity_reg "
        "client.csr client.crt"
    );

    if (ret != 0) {
        std::cerr << "[CLIENT] Certificate request failed\n";
        return 1;
    }

    std::cout << "[CLIENT] Certificate received successfully\n";
    return 0;
}
