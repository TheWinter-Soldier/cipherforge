/**
 * @file sha512.h
 * @author Kuldip Kundu
 * @brief A header file declaring functions required for impementing SHA-512, SHA-384, SHA-512/224 and SHA-512/256.
 * @date 2026-02-22
 */

#ifndef PERSONAL_SHA512_H
#define PERSONAL_SHA512_H

#include <stdint.h>               //for uint8_t, uint32_t and uint64_t
#include <stddef.h>               //for size_t

/**
 * @struct SHA512_CTX
 * 
 * @brief This struct maintains the current state of an ongoing hash computation.
 */
typedef struct {
    uint64_t state[8];            //Current hash value H0..H7
    uint64_t bitsProcessed_high;  //Higher 64-bits of the count of total number of bits processed so far
    uint64_t bitsProcessed_low;   //Lower 64-bits of the count of total number of bits processed so far
    uint8_t  data[128];           //Partial 1024-bit chunk
    uint32_t datalen;             //Number of bytes currently in buffer
} SHA512_CTX;

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX
 */
void sha512_init(SHA512_CTX *ctx);

/**
 * @brief A function that accepts a stream of data, stores it and upon having 128-bytes, compresses it.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX containing the current state
 * @param data[] An array of characters that holds the message or data being streamed
 * @param dataSize Size of the array data
 */
void sha512_update(SHA512_CTX *ctx, const uint8_t data[], size_t dataSize);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX containing the penultimate state
 * @param hash[] A character array where the final 64-byte hash will be stored
 */
void sha512_final(SHA512_CTX *ctx, uint8_t hash[]);

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX
 */
void sha384_init(SHA512_CTX *ctx);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX containing the penultimate state
 * @param hash[] A character array where the final 48-byte hash will be stored
 */
void sha384_final(SHA512_CTX *ctx, uint8_t hash[]);

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX
 */
void sha512_224_init(SHA512_CTX *ctx);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX containing the penultimate state
 * @param hash[] A character array where the final 28-byte hash will be stored
 */
void sha512_224_final(SHA512_CTX *ctx, uint8_t hash[]);

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX
 */
void sha512_256_init(SHA512_CTX *ctx);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA512_CTX containing the penultimate state
 * @param hash[] A character array where the final 32-byte hash will be stored
 */
void sha512_256_final(SHA512_CTX *ctx, uint8_t hash[]);

#endif   //PERSONAL_SHA512_H