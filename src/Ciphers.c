#include "Ciphers.h"
#include <stdio.h>      //for FILE
#include <stdlib.h>     //for EXIT_FAILURE
#include <errno.h>      //for perror()

const char* ciphers_version (void) {
    return CIPHERS_VERSION_STRING;
}

/* ================= SHA-2 family ================= */
#include "sha256.h"
#include "sha512.h"

size_t sha2_digest_size(HASH_SHA2_ALGORITHM alg) {
    switch (alg) {
        case HASH_SHA224:     return 28;
        case HASH_SHA256:     return 32;
        case HASH_SHA384:     return 48;
        case HASH_SHA512:     return 64;
        case HASH_SHA512_224: return 28;
        case HASH_SHA512_256: return 32;
        default:              return 0;
    }
}

int hash_sha2_buffer (const uint8_t *message, size_t len, uint8_t *output, HASH_SHA2_ALGORITHM alg) {
    switch (alg) {
        case HASH_SHA224: {
            SHA256_CTX ctx;

            sha224_init(&ctx);
            sha256_update(&ctx, message, len);
            sha224_final(&ctx, output);

            break;
        }

        case HASH_SHA256: {
            SHA256_CTX ctx;

            sha256_init(&ctx);
            sha256_update(&ctx, message, len);
            sha256_final(&ctx, output);

            break;
        }

        case HASH_SHA384: {
            SHA512_CTX ctx;

            sha384_init(&ctx);
            sha512_update(&ctx, message, len);
            sha384_final(&ctx, output);

            break;
        }

        case HASH_SHA512: {
            SHA512_CTX ctx;

            sha512_init(&ctx);
            sha512_update(&ctx, message, len);
            sha512_final(&ctx, output);

            break;
        }

        case HASH_SHA512_224: {
            SHA512_CTX ctx;

            sha512_224_init(&ctx);
            sha512_update(&ctx, message, len);
            sha512_224_final(&ctx, output);

            break;
        }

        case HASH_SHA512_256: {
            SHA512_CTX ctx;

            sha512_256_init(&ctx);
            sha512_update(&ctx, message, len);
            sha512_256_final(&ctx, output);

            break;
        }

        default: return -1;                                //Unsupported algorithm
    }

    return 0;
}

int hash_sha2_file (const char *filename, uint8_t *output, HASH_SHA2_ALGORITHM alg) {
    FILE *f = fopen(filename, "rb");
    if (!f) {
        perror("fopen() failed");
        exit(EXIT_FAILURE);
    }

    uint8_t buffer[4096];
    size_t n;

    switch (alg) {
        case HASH_SHA256: {
            SHA256_CTX ctx;

            sha256_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha256_update(&ctx, buffer, n);

            sha256_final(&ctx, output);
            break;
        }

        case HASH_SHA224: {
            SHA256_CTX ctx;

            sha224_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha256_update(&ctx, buffer, n);

            sha224_final(&ctx, output);
            break;
        }

        case HASH_SHA512: {
            SHA512_CTX ctx;

            sha512_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha512_update(&ctx, buffer, n);

            sha512_final(&ctx, output);
            break;
        }

        case HASH_SHA384: {
            SHA512_CTX ctx;

            sha384_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha512_update(&ctx, buffer, n);

            sha384_final(&ctx, output);
            break;
        }

        case HASH_SHA512_224: {
            SHA512_CTX ctx;

            sha512_224_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha512_update(&ctx, buffer, n);

            sha512_224_final(&ctx, output);
            break;
        }

        case HASH_SHA512_256: {
            SHA512_CTX ctx;

            sha512_256_init(&ctx);

            while ((n = fread(buffer, 1, sizeof(buffer), f)) > 0) sha512_update(&ctx, buffer, n);

            sha512_256_final(&ctx, output);
            break;
        }

        default:
            fclose(f);
            return -1;                                     //Unsupported algorithm
    }

    fclose(f);
    return 0;
}

/* ================= SHA-3 family ================= */

/* ================= Advance Encryption Standard ================= */

/* ================= Message Authentication Codes ================= */

/* ================= Key derivation functions ================= */