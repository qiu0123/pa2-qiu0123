#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <openssl/sha.h>

static int hexval(char c) {
    if ('0' <= c && c <= '9') return c - '0';
    if ('a' <= c && c <= 'f') return 10 + (c - 'a');
    if ('A' <= c && c <= 'F') return 10 + (c - 'A');
    return -1;
}

static int hex_to_bytes_32(const char *hex, uint8_t out[32]) {
    if (!hex) return -1;
    if (strlen(hex) != 64) return -1;

    for (int i = 0; i < 32; i++) {
        int hi = hexval(hex[2 * i]);
        int lo = hexval(hex[2 * i + 1]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static void strip_newline(char *s) {
    if (!s) return;
    size_t n = strlen(s);
    while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r')) {
        s[n - 1] = '\0';
        n--;
    }
}

static int is_ascii_letter(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static unsigned char to_upper_ascii(unsigned char c) {
    if (c >= 'a' && c <= 'z') return (unsigned char)(c - ('a' - 'A'));
    return c;
}

static unsigned char to_lower_ascii(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (unsigned char)(c + ('a' - 'A'));
    return c;
}

static void sha256_string(const char *s, uint8_t digest[32]) {
    SHA256((const unsigned char *)s, strlen(s), digest);
}

static int matches_target(const char *candidate, const uint8_t target[32]) {
    uint8_t digest[32];
    sha256_string(candidate, digest);
    return memcmp(digest, target, 32) == 0;
}

static void print_found(const char *pw, const char *hexhash) {
    printf("Found password: SHA256(%s) = %s\n", pw, hexhash);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <SHA256_hash_in_hex>\n", argv[0]);
        return 1;
    }

    const char *hexhash = argv[1];
    uint8_t target[32];

    if (hex_to_bytes_32(hexhash, target) != 0) {
        fprintf(stderr, "Error: hash must be 64 hex characters.\n");
        return 1;
    }

    char buf[4096];

    while (fgets(buf, sizeof(buf), stdin) != NULL) {
        strip_newline(buf);

        if (matches_target(buf, target)) {
            print_found(buf, hexhash);
            return 0;
        }

        size_t len = strlen(buf);

        for (size_t i = 0; i < len; i++) {
            unsigned char c = (unsigned char)buf[i];
            if (!is_ascii_letter(c)) continue;

            char tmp[4096];
            if (len >= sizeof(tmp)) break;
            memcpy(tmp, buf, len + 1);

            unsigned char cu = to_upper_ascii(c);
            if (cu != c) {
                tmp[i] = (char)cu;
                if (matches_target(tmp, target)) {
                    print_found(tmp, hexhash);
                    return 0;
                }
            }

            unsigned char cl = to_lower_ascii(c);
            if (cl != c) {
                tmp[i] = (char)cl;
                if (matches_target(tmp, target)) {
                    print_found(tmp, hexhash);
                    return 0;
                }
            }
        }
    }

    printf("Did not find a matching password\n");
    return 0;
}

