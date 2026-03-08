/**
 * @file Ciphers.h
 * @author Kuldip Kundu
 * @brief Public API for cryptographic primitives.
 * @date 2026-02-19
 */

#ifndef PERSONAL_CIPHERS_H
#define PERSONAL_CIPHERS_H

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================
    Library Versioning (Semantic Versioning: MAJOR.MINOR.PATCH)
   ============================================================ */

#define CIPHERS_VERSION_MAJOR 1
#define CIPHERS_VERSION_MINOR 1
#define CIPHERS_VERSION_PATCH 0

/* Packed numeric version: 1.0.0 -> 10000 */
#define CIPHERS_VERSION_NUMBER ((CIPHERS_VERSION_MAJOR * 10000) + (CIPHERS_VERSION_MINOR * 100) + CIPHERS_VERSION_PATCH)

/* Human-readable version string */
#define CIPHERS_VERSION_STRING "v1.1.0"

/**
 * @brief Optional runtime query
 * 
 * @return The packed numeric version
 */
const char* ciphers_version(void);

#include <stdint.h>          //for uint8_t
#include <stddef.h>          //for size_t

/* ============================================================
 *  Hash Functions
 * ============================================================ */

typedef enum {
    HASH_SHA224,
    HASH_SHA256,
    HASH_SHA384,
    HASH_SHA512,
    HASH_SHA512_224,
    HASH_SHA512_256
} HASH_SHA2_ALGORITHM;

/**
 * @brief A function to set the digest-size of output for any algorithm within the SHA-2 family.
 * 
 * @param alg Choice of algorithm
 * 
 * @return Digest size of the chosen algorithm, 0 otherwise
 */
size_t sha2_digest_size (HASH_SHA2_ALGORITHM alg);

/**
 * @brief A function to compute the hashes of message using any algorithm within the SHA-2 family.
 * 
 * @param message A character pointer to the string to be hashed
 * @param len Length of the buffer in bytes
 * @param output A character pointer to the computed hash
 * @param alg Choice of algorithm
 * 
 * @return 0 upon successful hash computation, -1 otherwise
 */
int hash_sha2_buffer (const uint8_t *message, size_t len, uint8_t *output, HASH_SHA2_ALGORITHM alg);

/**
 * @brief A function to compute the hashes of files (no practical restriction in size) using any algorithm within the SHA-2 family.
 * 
 * @param filename Full path of the file that needs to be hashed
 * @param output A character pointer to the computed hash
 * @param alg Choice of algorithm
 * 
 * @return 0 upon successful hash computation, -1 otherwise
 */
int hash_sha2_file (const char *filename, uint8_t *output, HASH_SHA2_ALGORITHM alg);

/* ============================================================
    Symmetric Encryption Algorithms
   ============================================================ */

#ifdef __cplusplus
}
#endif

#endif /* PERSONAL_CIPHERS_H */
