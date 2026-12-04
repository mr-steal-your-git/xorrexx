
#include <oqs/oqs.h>
#include <sodium.h>

#include <array>
#include <stdexcept>
#include <vector>
#include <iostream>

class PostQuantumExchange {
public:
    OQS_KEM* kem = nullptr;

    std::vector<uint8_t> publicKey;
    std::vector<uint8_t> secretKey;

    PostQuantumExchange() {
        kem = OQS_KEM_new("ML-KEM-768");

        if (!kem)
            throw std::runtime_error("ML-KEM unavailable");

        publicKey.resize(kem->length_public_key);
        secretKey.resize(kem->length_secret_key);

        if (OQS_KEM_keypair(
            kem,
            publicKey.data(),
            secretKey.data()
        ) != OQS_SUCCESS) {
            throw std::runtime_error("Key generation failed");
        }
    }

    std::vector<uint8_t> encapsulate(
        std::vector<uint8_t>& ciphertext
    ) {
        ciphertext.resize(kem->length_ciphertext);

        std::vector<uint8_t> sharedSecret(
            kem->length_shared_secret
        );

        if (OQS_KEM_encaps(
            kem,
            ciphertext.data(),
            sharedSecret.data(),
            publicKey.data()
        ) != OQS_SUCCESS) {
            throw std::runtime_error("Encapsulation failed");
        }

        return sharedSecret;
    }

    std::vector<uint8_t> decapsulate(
        const std::vector<uint8_t>& ciphertext
    ) {
        std::vector<uint8_t> sharedSecret(
            kem->length_shared_secret
        );

        if (ciphertext.size() != kem->length_ciphertext)
            throw std::runtime_error("Invalid ciphertext");

        if (OQS_KEM_decaps(
            kem,
            sharedSecret.data(),
            ciphertext.data(),
            secretKey.data()
        ) != OQS_SUCCESS) {
            throw std::runtime_error("Decapsulation failed");
        }

        return sharedSecret;
    }

    ~PostQuantumExchange() {
        if (kem) {
            sodium_memzero(
                secretKey.data(),
                secretKey.size()
            );

            OQS_KEM_free(kem);
        }
    }
};
