/* A small coverage-guided fuzzer, for compilers without libFuzzer. */
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
int LLVMFuzzerInitialize(int *, char ***);
int LLVMFuzzerTestOneInput(const uint8_t *, size_t);
#define MAP 65536U
#define MAXN 2300U
static uint8_t hit[MAP], seen[MAP];
__attribute__((no_sanitize_coverage)) void __sanitizer_cov_trace_pc(void) { uintptr_t p = (uintptr_t)__builtin_return_address(0); uint8_t *h = &hit[(p ^ (p >> 13)) % MAP]; if (*h != 255U) { (*h)++; } }
static uint64_t s = 88172645463325252ULL;
static uint32_t rnd(uint32_t n) { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return (uint32_t)(s >> 16) % n; }
static struct { uint8_t *d; size_t n; } pool[20000]; static unsigned np;
static unsigned bucket(unsigned v) { return v == 0 ? 0 : v < 4 ? 1U << (v - 1) : v < 8 ? 8 : v < 16 ? 16 : v < 32 ? 32 : v < 128 ? 64 : 128; }
static uint8_t cur[MAXN]; static size_t curn;
static void run(const uint8_t *d, size_t n)
{
    memcpy(cur, d, n); curn = n;
    FILE *f = NULL; (void)f;
    memset(hit, 0, sizeof(hit)); LLVMFuzzerTestOneInput(d, n);
    int fresh = 0;
    for (unsigned i = 0; i < MAP; i++) { unsigned b = bucket(hit[i]); if (b & ~(unsigned)seen[i]) { seen[i] |= (uint8_t)b; fresh = 1; } }
    if (fresh && np < 20000U) { pool[np].d = malloc(n + 1U); memcpy(pool[np].d, d, n); pool[np++].n = n; }
}
void __asan_on_error(void) { FILE *f = fopen("build/fuzz/crash", "wb"); fwrite(cur, 1, curn, f); fclose(f); fprintf(stderr, "input saved to build/fuzz/crash\n"); }
int main(int c, char **v)
{
    LLVMFuzzerInitialize(&c, &v); s ^= (uint64_t)time(NULL) << 20;
    if (c == 2) { FILE *f = fopen(v[1], "rb"); static uint8_t b[MAXN]; size_t n = fread(b, 1, MAXN, f); run(b, n); return 0; }
    DIR *d = opendir(v[1]); struct dirent *e; char p[512]; uint8_t b[MAXN];
    while ((e = readdir(d)) != NULL) { snprintf(p, sizeof(p), "%s/%s", v[1], e->d_name); FILE *f = fopen(p, "rb"); if (f && e->d_name[0] != '.') { run(b, fread(b, 1, MAXN, f)); fclose(f); } }
    closedir(d);
    time_t end = time(NULL) + atoi(v[2]); unsigned long n = 0;
    for (; time(NULL) < end; n++) {
        unsigned k = rnd(np); size_t len = pool[k].n; memcpy(b, pool[k].d, len);
        for (unsigned m = 1U + rnd(6); m > 0U; m--) {
            switch (rnd(8)) {
                case 0: if (len) { b[rnd((uint32_t)len)] ^= (uint8_t)(1U << rnd(8)); } break;
                case 1: if (len) { b[rnd((uint32_t)len)] = (uint8_t)rnd(256); } break;
                case 2: if (len) { static const uint8_t x[] = { 0, 1, 0x7f, 0x80, 0x81, 0xb7, 0xb8, 0xbf, 0xc0, 0xf7, 0xf8, 0xff, 32, 64 }; b[rnd((uint32_t)len)] = x[rnd(sizeof(x))]; } break;
                case 3: if (len > 2U) { size_t a = rnd((uint32_t)len), q = 1U + rnd((uint32_t)(len - a)); memmove(b + a, b + a + q, len - a - q); len -= q; } break;
                case 4: { size_t q = 1U + rnd(40); if (len + q <= MAXN) { size_t a = rnd((uint32_t)len + 1U); memmove(b + a + q, b + a, len - a); for (size_t i = 0; i < q; i++) { b[a + i] = (uint8_t)rnd(256); } len += q; } } break;
                case 5: { unsigned o = rnd(np); if (pool[o].n && len) { size_t a = rnd((uint32_t)len), z = rnd((uint32_t)pool[o].n), q = pool[o].n - z; if (a + q > MAXN) { q = MAXN - a; } memcpy(b + a, pool[o].d + z, q); if (a + q > len) { len = a + q; } } } break;
                case 6: if (len > 1U) { len = 1U + rnd((uint32_t)len); } break;
                default: if (len) { size_t a = rnd((uint32_t)len); b[a] = (uint8_t)(b[a] + rnd(9) - 4); } break;
            }
        }
        run(b, len);
    }
    void fuzz_report(void); fuzz_report();
    unsigned cov = 0; for (unsigned i = 0; i < MAP; i++) { cov += seen[i] != 0U; }
    printf("%lu inputs, %u kept, %u code points reached, no failure\n", n, np, cov);
    fflush(stdout); return 0;
}
