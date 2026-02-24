#ifndef CERT_VERIFY_H
#define CERT_VERIFY_H

#include <string>

// Returns true if certificate chain is valid
bool verify_certificate_chain(
    const std::string& peer_cert_path,
    const std::string& intermediate_cert_path,
    const std::string& trusted_root_cert_path
);

#endif
