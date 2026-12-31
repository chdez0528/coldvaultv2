/* NIST's own test cases (tests/pq-vectors.txt) for the quantum-safe algorithms. */
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define MLK_CONFIG_FILE "cv_mlkem.h"
#include "mlkem_native.h"
#include "slh_dsa.h"

static size_t unhex(const char *s, uint8_t **out)
{
    size_t n = (s[0] == '-') ? 0U : strlen(s) / 2U;
    uint8_t *b = malloc(n + 1U);                       /* exact size, so that ASan sees any overrun */
    if (b == NULL) { exit(2); }
    b = realloc(b, (n > 0U) ? n : 1U);
    for (size_t i = 0U; i < n; i++) { unsigned v; if (sscanf(s + (2U * i), "%2x", &v) != 1) { exit(2); } b[i] = (uint8_t)v; }
    *out = b;
    return n;
}
int main(int argc, char **argv)
{
    static char line[200000];
    unsigned good = 0U, bad = 0U, fails = 0U, kem = 0U, keys = 0U;
    FILE *f = (argc > 1) ? fopen(argv[1], "r") : NULL;
    if (f == NULL) { return 2; }
    while (fgets(line, sizeof(line), f) != NULL) {
        char *w[7] = { 0 };
        unsigned n = 0U;
        for (char *p = strtok(line, " \n"); p != NULL && n < 7U; p = strtok(NULL, " \n")) { w[n++] = p; }
        if (n == 7U && strcmp(w[0], "slh") == 0) {
            uint8_t *k, *c, *m, *s;
            (void)unhex(w[3], &k);
            size_t cn = unhex(w[4], &c), mn = unhex(w[5], &m), sn = unhex(w[6], &s);
            int want = w[2][0] == '1', got = slh_verify(m, mn, s, sn, c, cn, k, &slh_dsa_sha2_128s);
            if (got != want) { printf("FAIL slh %s\n", w[1]); fails++; }
            if (want) {                                /* every part of a good signature matters */
                good++;
                for (size_t i = 0U; i < sn; i += 157U) { s[i] ^= 1U; if (slh_verify(m, mn, s, sn, c, cn, k, &slh_dsa_sha2_128s) != 0) { printf("FAIL slh %s byte %zu\n", w[1], i); fails++; } s[i] ^= 1U; }
                if (slh_verify(m, mn, s, sn, c, cn - 1U, k, &slh_dsa_sha2_128s) != 0) { printf("FAIL slh %s context\n", w[1]); fails++; }
            } else { bad++; }
            free(k); free(c); free(m); free(s);
        }
        bool secret = n == 6U && strcmp(w[0], "kem") == 0, key = n == 4U && strcmp(w[0], "kemkey") == 0;
        if (secret || key) {
            uint8_t *ek, *m, *c, *k, ct[1088], ss[32], zero[32] = { 0 };
            if (unhex(w[secret ? 2 : 3], &ek) != 1184U) { printf("FAIL kem %s\n", w[1]); fails++; free(ek); continue; }
            if (secret) {
                (void)unhex(w[3], &m); (void)unhex(w[4], &c); (void)unhex(w[5], &k);
                if (cv_mlkem_enc_derand(ct, ss, ek, m) != 0 || memcmp(ct, c, 1088U) != 0 || memcmp(ss, k, 32U) != 0) { printf("FAIL kem %s\n", w[1]); fails++; }
                free(m); free(c); free(k); kem++;
            } else {
                if ((cv_mlkem_enc_derand(ct, ss, ek, zero) == 0) != (w[2][0] == '1')) { printf("FAIL kem key %s\n", w[1]); fails++; }
                keys++;
            }
            free(ek);
        }
    }
    (void)fclose(f);
    if (kem < 6U || keys < 6U || good < 2U || bad < 6U) { printf("FAIL: test cases are missing\n"); fails++; }
    printf("quantum-safe: %u good and %u bad signatures, %u ML-KEM secrets and %u keys of NIST, %u failures\n", good, bad, kem, keys, fails);
    return (fails == 0U) ? 0 : 1;
}
