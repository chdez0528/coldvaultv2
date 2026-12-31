/*
 * Compares addresses, payments and signatures with ones made by each network's own
 * published software (tests/make-vectors). Wallet: "abandon" 11 times, then "about".
 *   prev <output> <transaction>       before a payment that spends it
 *   <coin> <path> <address> <request> <signature> <payment> [what the screen must say]
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <secp256k1.h>
#include <secp256k1_schnorrsig.h>
#include "cv_btc.h"
#include "cv_coin_util.h"
#define NEED(c) do { if (!(c)) { fprintf(stderr, "vector line %d, coin %u: %s\n", line, id, #c); exit(1); } } while (0)
static size_t unhex(const char *s, uint8_t *o, size_t max)
{ size_t n = 0U; unsigned v; if (strcmp(s, "-") == 0) { return 0U; } while (n < max && s[0] != '\0' && sscanf(s, "%2x", &v) == 1) { o[n++] = (uint8_t)v; s += 2; } return n; }
unsigned vectors(const char *file)
{
    static char t[70000], *f[7];
    static uint8_t raw[8192], want[2200], sig[CV_MAX_SIG_LEN];
    unsigned id = 0U, done = 0U; int line = 0;
    uint8_t seed[64];
    FILE *in = fopen(file, "r");
    NEED(in != NULL && cv_bip39_mnemonic_to_seed("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about", "", seed) == CV_CRYPTO_OK);
    bool first = true;
    while (fgets(t, sizeof(t), in) != NULL) {
        line++;
        if (t[0] == '#' || t[0] == '\n') { continue; }
        unsigned k = 0U;
        for (char *p = t; k < 7U; k++) { f[k] = p; p += strcspn(p, (k == 6U) ? "\n" : " \n"); if (*p == '\0' || *p == '\n') { *p = '\0'; k++; break; } *p++ = '\0'; }
        if (strcmp(f[0], "prev") == 0) {
            size_t n = unhex(f[2], raw, sizeof(raw));
            NEED(cv_btc_prev((uint8_t)(3U | (first ? 4U : 0U)), (uint32_t)atoi(f[1]), raw, n));
            first = false;
            continue;
        }
        first = true;
        id = (unsigned)atoi(f[0]);
        const cv_coin_adapter_t *c = cv_coin_find_by_id((uint16_t)id);
        NEED(c != NULL && k >= 5U);
        uint32_t path[8]; size_t pn = 0U;
        for (char *p = f[1]; pn < 8U; p++) { path[pn++] = (uint32_t)strtoul(p, &p, 10); if (*p != '/') { break; } }
        cv_hd_key_t key, leaf;
        cv_clear_sign_summary_t s;
        char a[128];
        NEED(cv_hd_derive_path(seed, c->curve, path, pn, &key) == CV_CRYPTO_OK);
        static const uint32_t zero[2] = { 0U, 0U };
        leaf = key;
        if (c->parse_keyed != NULL && c->curve == CV_CURVE_SECP256K1) { NEED(cv_hd_derive_child(&key, zero, 2U, &leaf) == CV_CRYPTO_OK); }
        NEED(c->derive_address(&leaf, 44U, a, sizeof(a)) == CV_COIN_OK);
        if (strcmp(a, f[2]) != 0) { fprintf(stderr, "address %s, want %s\n", a, f[2]); NEED(false); }
        size_t n = unhex(f[3], raw, sizeof(raw)), sl = sizeof(sig), wn;
        cv_coin_err_t rc = (c->parse_keyed != NULL) ? c->parse_keyed(&key, raw, n, &s) : c->parse_tx(raw, n, &s);
        NEED(rc == CV_COIN_OK);
        if (k == 7U) {
            char shown[700];
            snprintf(shown, sizeof(shown), "%s|%s|%s|%s", s.network, s.amount, s.recipient, s.fee);
            for (unsigned i = 0U; i < s.extra_line_count; i++) { strcat(shown, "|"); strcat(shown, s.extra_lines[i]); }
            if (strcmp(shown, f[6]) != 0) { fprintf(stderr, "shown: %s\nwant:  %s\n", shown, f[6]); NEED(false); }
        } else if (getenv("CV_SHOW") != NULL) {
            printf("%u %s|%s|%s|%s", id, s.network, s.amount, s.recipient, s.fee);
            for (unsigned i = 0U; i < s.extra_line_count; i++) { printf("|%s", s.extra_lines[i]); }
            printf("\n");
        }
        /* cut short or longer than it should be: refused */
        cv_clear_sign_summary_t bad;
        for (size_t cut = 1U; cut < n; cut += 1U + (n / 40U)) { NEED(((c->parse_keyed != NULL) ? c->parse_keyed(&key, raw, n - cut, &bad) : c->parse_tx(raw, n - cut, &bad)) != CV_COIN_OK); }
        raw[n] = 0U;
        NEED(((c->parse_keyed != NULL) ? c->parse_keyed(&key, raw, n + 1U, &bad) : c->parse_tx(raw, n + 1U, &bad)) != CV_COIN_OK);
        NEED(c->sign_tx(&key, raw, n, sig, &sl) == CV_COIN_OK);
        wn = unhex(f[4], want, sizeof(want));
        if (wn == 32U) {      /* Schnorr signatures differ every time: check ours against their hash */
            secp256k1_context *sc = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
            secp256k1_xonly_pubkey x;
            NEED(secp256k1_xonly_pubkey_parse(sc, &x, sig + 1) == 1 && secp256k1_schnorrsig_verify(sc, sig + 33, want, 32U, &x) == 1);
            secp256k1_context_destroy(sc);
            wn = 0U;
        }
        size_t pub = (c->curve == CV_CURVE_SECP256K1) ? 33U : 32U, body = pub + ((c->curve == CV_CURVE_SECP256K1) ? 65U : 64U);
        if (wn > 64U) { NEED(sl == wn && memcmp(sig, want, wn) == 0); }       /* one signature per input */
        else {
            size_t pay = unhex(f[5], raw, sizeof(raw));
            if (sl != body + pay || memcmp(sig + body, raw, pay) != 0) {
                fprintf(stderr, "payment ours:\n"); for (size_t i = body; i < sl; i++) { fprintf(stderr, "%02x", sig[i]); }
                fprintf(stderr, "\nwant:\n%s\n", f[5]); NEED(false);
            }
            NEED(wn == 0U || memcmp(sig + pub, want, 64U) == 0);
        }
        done++;
    }
    fclose(in);
    return done;
}
