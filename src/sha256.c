/**
 * @file sha256.c
 * @author Kuldip Kundu
 * @brief An implementation of SHA-256, a secure hashing algorithm which is part of the SHA2 family.
 * @date 2026-02-19
 */

#include "sha256.h"

/*
static inline uint32_t rotr(uint32_t x, uint32_t n) {      //Compiler intrinsic right rotator function
    return __builtin_rotateright32(x, n);
}
*/

/**
 * @brief Function to right rotate a 32-bit string.
 * 
 * @param x A 32-bit string
 * @param n Number of bits by which x is rotated
 * 
 * @return x right rotated by n bits
 */
static inline uint32_t rotr(uint32_t x, uint32_t n) {                     
    return (x >> n) | (x << (32 - n));
}

/**
 * @brief Functional implementation of 'Choose'.
 * 
 * @details The function checks x, y and z bitwise. 
 * If a bit in x is 1, the corresponding bit of y is chosen. 
 * Otherwise, the corresponding bit of z is chosen
 * 
 * @param x A 32-bit string
 * @param y A 32-bit string
 * @param z A 32-bit string
 * 
 * @return A 32-bit string with its bits chosen on the basis of composition of x
 */
static inline uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (~x & z);
}

/**
 * @brief Functional implementation of 'Majority'.
 * 
 * @details The function checks x, y and z bitwise. 
 * Each bit of the result is the majority value of the three input bits.
 * If at least two are 1, then output is 1, otherwise 0.
 * 
 * @param x A 32-bit string
 * @param y A 32-bit string
 * @param z A 32-bit string
 * 
 * @return A 32-bit string whose bits are chosen by majority
 */
static inline uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

/**
 * @brief Functional implementation of Σ0. Ensures mixing, enhances non-linearity and avalance effect during compression.
 * 
 * @param x A 32-bit string
 * 
 * @return A 32-bit string
 */
static inline uint32_t SIGMA0(uint32_t x) {
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
}

/**
 * @brief Functional implementation of Σ1. Ensures mixing, enhances non-linearity and avalance effect during compression.
 * 
 * @param x A 32-bit string
 * 
 * @return A 32-bit string
 */
static inline uint32_t SIGMA1(uint32_t x) {
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
}

/**
 * @brief Functional implementation of σ0. Ensures mixing and creation of unpredictable words during message scheduling.
 * 
 * @param x A 32-bit string
 * 
 * @return A 32-bit string
 */
static inline uint32_t sigma0(uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}

/**
 * @brief Functional implementation of σ1. Ensures mixing and creation of unpredictable words during message scheduling.
 * 
 * @param x A 32-bit string
 * 
 * @return A 32-bit string
 */
static inline uint32_t sigma1(uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

//The initial hash values are the first 32 bits of the fractional parts of the square roots of the first 8 primes 2..19
static const uint32_t H_SHA_256[8] = {
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
};

//The initial hash values are the second 32 bits of the fractional parts of the square roots of the 9th through 16th primes 23..53
static const uint32_t H_SHA_224[8] = {
    0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939, 0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4
};

//The initial hash values are the first 32 bits of the fractional parts of the cube roots of the first 64 primes 2..311
static const uint32_t K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
};

/**
 * @brief A function that compresses a 512-bit block of raw message into an intermediate hash value.
 * 
 * @details Implements message scheduling and compression.
 * 
 * @param ctx A pointer to a struct of type SHA256_CTX containing the penultimate state
 * @param data[] The current 512-bit block that is being compressed
 */
static void sha256_transform(SHA256_CTX *ctx, const uint8_t data[]) {
    uint32_t W[64], a, b, c, d, e, f, g, h;

    for (size_t i = 0; i < 16; i++) {                         //Putting the current 512-bit block into 16 words each of size 32-bits
        W[i] = ((uint32_t)data[4 * i] << 24) | ((uint32_t)data[(4 * i) + 1] << 16) | ((uint32_t)data[(4 * i) + 2] << 8) | (uint32_t)data[(4 * i) + 3];
    }

    for (size_t i = 16; i < 64; i++) {                        //Message scheduling to fill the other 48 words
        W[i] = W[i-16] + sigma0(W[i-15]) + W[i-7] + sigma1(W[i-2]);
    }

    a = ctx->state[0];
    b = ctx->state[1];
    c = ctx->state[2];
    d = ctx->state[3];
    e = ctx->state[4];
    f = ctx->state[5];
    g = ctx->state[6];
    h = ctx->state[7];

    for (size_t i = 0; i < 64; i++) {                         //Main loop of the compression function
        uint32_t temp1, temp2;

        temp1 = h + SIGMA1(e) + ch(e, f, g) + K[i] + W[i];
        temp2 = SIGMA0(a) + maj(a, b, c);

        h = g;     
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

void sha256_init(SHA256_CTX *ctx) {
    for (size_t i = 0; i < 8; i++) {
        ctx->state[i] = H_SHA_256[i];                      //Assigning the initial hash values to the state variables
    }

    ctx->bitsProcessed = 0;                                //Initialising number of bits processed to zero
    ctx->datalen = 0;                                      //Initialising the current number of bytes in buffer to 0 
}

void sha256_update(SHA256_CTX *ctx, const uint8_t data[], size_t dataSize) {
    for (size_t i = 0; i < dataSize; i++) {                //Accepts byte after byte into data and updates the buffer size variable datalen 
        ctx->data[ctx->datalen] = data[i];
        ctx->datalen++;

        if (ctx->datalen == 64) {                          //Once the buffer has 64 bytes, immediate compression is done; Number of bits processed is increased by 512 and datalen is reset
            sha256_transform(ctx, ctx->data);
            
            ctx->bitsProcessed += 512;
            ctx->datalen = 0;
        }
    }
}

void sha256_final(SHA256_CTX *ctx, uint8_t hash[]) {
    size_t i = ctx->datalen;
    uint64_t messageLength;

    ctx->data[i++] = 0x80;                                 //Append 0x80

    if (i > 56) {                                          //Not enough space for message length
        while (i < 64) ctx->data[i++] = 0x00;

        sha256_transform(ctx, ctx->data);

        i = 0;                                             //Clearing the slate; further padding needs to be done on a new block
    }

    while (i < 56) ctx->data[i++] = 0x00;                  //Pad with zeros until 56 bytes

    messageLength = ctx->bitsProcessed + (ctx->datalen * 8);

    //Padding the 64-bit length in big-endian
    ctx->data[63] = messageLength & 0xff;
    ctx->data[62] = (messageLength >> 8) & 0xff;
    ctx->data[61] = (messageLength >> 16) & 0xff;
    ctx->data[60] = (messageLength >> 24) & 0xff;
    ctx->data[59] = (messageLength >> 32) & 0xff;
    ctx->data[58] = (messageLength >> 40) & 0xff;
    ctx->data[57] = (messageLength >> 48) & 0xff;
    ctx->data[56] = (messageLength >> 56) & 0xff;

    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; i++) {                              //Convert state to bytes (big-endian)
        /* 
        The idea is that the MSB of ctx->state[0] go to hash[0], hence, we write hash[0] = ctx->state[0] >> 24
        Similarly the second MSB goes to hash[1], hence, we write hash[1] = ctx->state[0] >> 16
        Continuing, we can get hash[2] and hash[3] via right-shifting by 8 and 0 respectively.
        This can be generalised by the formula hash[i] = ctx->state[0] >> (24 - (i * 8)) for one pass of of i from 0 to 3.
        Similarly, all others are derived. Masking with 0xff is done to ensure upper bits are indeed 0, although the same is ensured because we are assigning to uint8_t.
        */
        hash[i]      = (ctx->state[0] >> (24 - (i * 8))) & 0xff;
        hash[i + 4]  = (ctx->state[1] >> (24 - (i * 8))) & 0xff;
        hash[i + 8]  = (ctx->state[2] >> (24 - (i * 8))) & 0xff;
        hash[i + 12] = (ctx->state[3] >> (24 - (i * 8))) & 0xff;
        hash[i + 16] = (ctx->state[4] >> (24 - (i * 8))) & 0xff;
        hash[i + 20] = (ctx->state[5] >> (24 - (i * 8))) & 0xff;
        hash[i + 24] = (ctx->state[6] >> (24 - (i * 8))) & 0xff;
        hash[i + 28] = (ctx->state[7] >> (24 - (i * 8))) & 0xff;
    }
}

void sha224_init(SHA256_CTX *ctx) {
    for (size_t i = 0; i < 8; i++) {
        ctx->state[i] = H_SHA_224[i];                      //Assigning the initial hash values to the state variables
    }

    ctx->bitsProcessed = 0;                                //Initialising number of bits processed to zero
    ctx->datalen = 0;                                      //Initialising the current number of bytes in buffer to 0 
}

void sha224_final(SHA256_CTX *ctx, uint8_t hash[]) {
    size_t i = ctx->datalen;
    uint64_t messageLength;

    ctx->data[i++] = 0x80;                                 //Append 0x80

    if (i > 56) {                                          //Not enough space for message length
        while (i < 64) ctx->data[i++] = 0x00;

        sha256_transform(ctx, ctx->data);

        i = 0;                                             //Clearing the slate; further padding needs to be done on a new block
    }

    while (i < 56) ctx->data[i++] = 0x00;                  //Pad with zeros until 56 bytes

    messageLength = ctx->bitsProcessed + (ctx->datalen * 8);

    //Padding the 64-bit length in big-endian
    ctx->data[63] = messageLength & 0xff;
    ctx->data[62] = (messageLength >> 8) & 0xff;
    ctx->data[61] = (messageLength >> 16) & 0xff;
    ctx->data[60] = (messageLength >> 24) & 0xff;
    ctx->data[59] = (messageLength >> 32) & 0xff;
    ctx->data[58] = (messageLength >> 40) & 0xff;
    ctx->data[57] = (messageLength >> 48) & 0xff;
    ctx->data[56] = (messageLength >> 56) & 0xff;

    sha256_transform(ctx, ctx->data);

    for (i = 0; i < 4; i++) {                              //Convert state to bytes (big-endian)
        hash[i]      = (ctx->state[0] >> (24 - (i * 8))) & 0xff;
        hash[i + 4]  = (ctx->state[1] >> (24 - (i * 8))) & 0xff;
        hash[i + 8]  = (ctx->state[2] >> (24 - (i * 8))) & 0xff;
        hash[i + 12] = (ctx->state[3] >> (24 - (i * 8))) & 0xff;
        hash[i + 16] = (ctx->state[4] >> (24 - (i * 8))) & 0xff;
        hash[i + 20] = (ctx->state[5] >> (24 - (i * 8))) & 0xff;
        hash[i + 24] = (ctx->state[6] >> (24 - (i * 8))) & 0xff;
        //The last word (32-bits) is ommited in the output
    }
}