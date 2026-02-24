#include <cstdlib>
#include <iostream>

int main() {
    std::cout << "[Intermediate CA] Requesting CA certificate...\n";

    int ret = system(
        "../ca_registration_service/ca_reg_server "
        "intermediate_ca.csr intermediate_ca.crt"
    );

    if (ret != 0) {
        std::cerr << "CA registration failed\n";
        return 1;
    }

    std::cout << "Intermediate CA certificate received successfully\n";
    return 0;
}
