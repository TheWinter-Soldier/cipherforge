/**
 * @file sha256.h
 * @author Kuldip Kundu
 * @brief A header file declaring functions required for impementing SHA-256 and SHA-224.
 * @date 2026-02-19
 */

#ifndef PERSONAL_SHA256_H
#define PERSONAL_SHA256_H

#include <stdint.h>          //for uint8_t, uint32_t and uint64_t
#include <stddef.h>          //for size_t

/**
 * @struct SHA256_CTX
 * 
 * @brief This struct maintains the current state of an ongoing hash computation.
 */
typedef struct {
    uint32_t state[8];       //Current hash value H0..H7
    uint64_t bitsProcessed;  //Total number of bits processed so far
    uint8_t  data[64];       //Partial 512-bit chunk
    uint32_t datalen;        //Number of bytes currently in buffer
} SHA256_CTX;

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX
 */
void sha256_init(SHA256_CTX *ctx);

/**
 * @brief A function that accepts a stream of data, stores it and upon having 64-bytes, compresses it.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX containing the current state
 * @param data[] An array of characters that holds the message or data being streamed
 * @param dataSize Size of the array data
 */
void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t dataSize);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX containing the penultimate state
 * @param hash[] A character array where the final 32-byte hash will be stored
 */
void sha256_final(SHA256_CTX *ctx, uint8_t hash[]);

/**
 * @brief A function to initiate the state in the context structure with initial constants.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX
 */
void sha224_init(SHA256_CTX *ctx);

/**
 * @brief A function that handles the message padding and final one or two compressions.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX containing the penultimate state
 * @param hash[] A character array where the final 28-byte hash will be stored
 */
void sha224_final(SHA256_CTX *ctx, uint8_t hash[]);

#endif   //PERSONAL_SHA256_H