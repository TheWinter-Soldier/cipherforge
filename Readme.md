# Ciphers

A lightweight cryptographic primitives library written exclusively in C.

Currently implemented:
- Full SHA-2 family
  - SHA-224
  - SHA-256
  - SHA-384
  - SHA-512
  - SHA-512/224
  - SHA-512/256

Version: 1.1.0

---

## Features

- Clean, portable C17 implementation
- No external dependencies
- Streaming API (init/update/final)
- One-shot buffer hashing API
- File hashing API
- Enum-based algorithm dispatch
- Proper big-endian encoding
- Fully verified against standard test vectors

---

## Implemented Algorithms

### SHA-2 (32-bit core)
- SHA-224
- SHA-256

### SHA-2 (64-bit core)
- SHA-384
- SHA-512
- SHA-512/224
- SHA-512/256

---

## Example Usage (Buffer Hashing)

```c
#include "Ciphers.h"

int main() {
    const char *msg = "The quick brown fox jumps over the lazy dog";
    uint8_t output[64];

    hash_sha2_buffer((const uint8_t *)msg, strlen(msg), output, HASH_SHA512);

    for (size_t i = 0; i < hash_digest_size(HASH_SHA512); i++)
        printf("%02x", output[i]);

    return 0;
}
```

---

## Test Vectors

Reference test vectors used for validation are available in:

docs/sha-test-vectors.pdf