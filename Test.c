#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include "Ciphers.h"

#define MILLION 1000000U

static void print_hex(const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; i++) {
        if (i % 4 == 0) printf(" ");                       //Prints a whitespace after every 4 bytes
        printf("\x1b[36m%02x\x1b[0m", data[i]);            //Prints very byte as 2 character hexadecimal
    }
    printf("\n");
}

int main() {
    const char *input = "abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    const char *filename = "./docs/sample_file.txt";
    const uint8_t *message = (const uint8_t *)input;
    size_t len = strlen(input);
    clock_t start = 0, end = 0;
    double cpu_time_used;
    short choice = 0;

    HASH_SHA2_ALGORITHM algorithms[] = {
        HASH_SHA224,
        HASH_SHA256,
        HASH_SHA384,
        HASH_SHA512,
        HASH_SHA512_224,
        HASH_SHA512_256
    };

    const char *names[] = {
        "SHA-224",
        "SHA-256",
        "SHA-384",
        "SHA-512",
        "SHA-512/224",
        "SHA-512/256"
    };

    while(1) {
        printf("Options:\n");
        printf("0. Exit program\n");
        printf("1. Check the hash outputs of a hardcoded string for all functions in SHA2 family.\n");
        printf("2. Check the hash outputs of a pre-existing file for all functions in SHA2 family.\n");
        printf("3. Check the hash outputs of a hardcoded string for all functions in SHA2 family.\n");
        printf("4. Check the hash outputs of a pre-existing file for all functions in SHA2 family.\n");
        printf("\nEnter your choice as numbers only: ");

        if (scanf("%hu", &choice) != 1) {
            fprintf(stderr, "Invalid input. Expected a number.\n");
            return 1; 
        }

        switch (choice) {
            case 0: {
                printf("\nExiting program.\n");
                return 0;
            }

            case 1: {
                printf("\x1b[1m\nInput:\x1b[0m \"\x1b[93m%s\x1b[0m\"\n\n", input);

                for (size_t i = 0; i < sizeof(algorithms)/sizeof(algorithms[0]); i++) {
                    uint8_t output[64];                                //Maximum possible digest size
                    size_t digest_size = sha2_digest_size(algorithms[i]);

                    start = clock();                                   //Starting timekeeping
                    if (hash_sha2_buffer(message, len, output, algorithms[i]) != 0) {
                        printf("%s: ERROR\n", names[i]);

                        continue;
                    }
                    end = clock();                                     //Ending timekeeping

                    printf("\x1b[1m%-12s:\x1b[0m", names[i]);
                    print_hex(output, digest_size);
                }

                break;
            }

            case 2: {
                printf("\x1b[1m\nFile chosen:\x1b[0m \"\x1b[93m%s\x1b[0m\"\n\n", filename);

                for (size_t i = 0; i < sizeof(algorithms)/sizeof(algorithms[0]); i++) {
                    uint8_t output[64];                                //Maximum possible digest size
                    size_t digest_size = sha2_digest_size(algorithms[i]);

                    start = clock();                                   //Starting timekeeping
                    if (hash_sha2_file(filename, output, algorithms[i]) != 0) {
                        printf("%s: ERROR\n", names[i]);

                        continue;
                    }
                    end = clock();                                     //Ending timekeeping

                    printf("\x1b[1m%-12s:\x1b[0m", names[i]);
                    print_hex(output, digest_size);
                }

                break;
            }

            //Other cases

            default: {
                printf("Please select a number in the expected range.");

                break;
            }
        }

        cpu_time_used = ((double)(end - start)) / CLOCKS_PER_SEC;

        printf("\x1b[3;31m\nSix hashes calculated in %.3f micro-seconds.\n\x1b[0m", cpu_time_used * MILLION);
    }

    return 0;
}