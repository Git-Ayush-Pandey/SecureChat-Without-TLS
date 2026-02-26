#include <cstdlib>
#include <iostream>

int main() {
    std::cout << "[INT-CA] Sending CSR to CA services...\n";

    int ret = system(
        "../../ca_services/ca_reg int_ca.csr int_ca.crt"
    );

    if (ret != 0) {
        std::cerr << "[INT-CA] Certificate request failed\n";
        return 1;
    }

    std::cout << "[INT-CA] Certificate received successfully\n";
    std::cout << "          Stored as int_ca.crt\n";

    return 0;
}
