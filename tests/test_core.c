/**
 * @file test_coldvault.c
 * @brief Comprehensive security & cryptographic verification suite for Azael.
 */

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_recovery.h>
#include <secp256k1_schnorrsig.h>
#include <sodium.h>

#include "cv_btc.h"
#include "cv_tokens.h"
#include "cv_coin_registry.h"
#include "cv_entropy_bip39.h"
#include "cv_pin_vault.h"
#include "atecc_frame.h"
#include "cv_board.h"
#include "cv_wallet_fsm.h"
#include "cv_wire_proto.h"
#include "cv_ui_flow.h"

static int g_passed = 0;
#define CHECK(cond) do {     if (!(cond)) {         fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, #cond);         exit(1);     }     g_passed++; } while (0)

static void hex_to_bytes(const char *hex, uint8_t *out, size_t out_len)
{
    for (size_t i = 0; i < out_len; i++) {
        unsigned int v = 0;
        CHECK(sscanf(hex + (i * 2U), "%2x", &v) == 1);
        out[i] = (uint8_t)v;
    }
}

/* =========================================================================
 * Mock Hardware Backends for Host Unit Testing
 * ========================================================================= */
static bool g_mock_mcu_rng_fail = false;
int cv_platform_random(uint8_t *out, size_t len)
{
    if (g_mock_mcu_rng_fail) {
        return -1;
    }
    randombytes_buf(out, len);
    return 0;
}

#define CHECK_QUIET(c) do { if (!(c)) { fprintf(stderr, "FAILED line %d: %s\n", __LINE__, #c); exit(1); } } while (0)
static uint32_t g_mock_counter = 100U;
static uint64_t g_mock_time_ms = 10000U;
static uint8_t  g_mock_nvs_blob[sizeof(cv_vault_record_t)];
static size_t   g_mock_nvs_len = 0U;
static bool     g_mock_nvs_present = false;
static bool     g_mock_se_wiped = false;
static bool     g_mock_trng_force_zero = false;
static bool     g_mock_trng_force_dup = false;
static uint8_t  g_mock_dup_sample[32];

static int mock_se050_rng(uint8_t *out, size_t len)
{
    if (g_mock_trng_force_zero) {
        memset(out, 0, len);
        return 0;
    }
    if (g_mock_trng_force_dup) {
        memcpy(out, g_mock_dup_sample, len);
        return 0;
    }
    randombytes_buf(out, len);
    return 0;
}

static int mock_atecc_rng(uint8_t *out, size_t len)
{
    if (g_mock_trng_force_dup) {
        memcpy(out, g_mock_dup_sample, len);
        return 0;
    }
    randombytes_buf(out, len);
    return 0;
}

static uint8_t g_seen_se[32], g_seen_at[32];       /* what each chip was given last */
static int mock_se050_derive(const uint8_t *pk, size_t len, uint8_t out[32])
{
    memcpy(g_seen_se, pk, 32U);
    uint8_t key[32];
    memset(key, 0x50, sizeof(key));
    crypto_auth_hmacsha256(out, pk, len, key);
    return 0;
}

static int mock_atecc_derive(const uint8_t *pk, size_t len, uint8_t out[32])
{
    memcpy(g_seen_at, pk, 32U);
    uint8_t key[32];
    memset(key, 0x60, sizeof(key));
    crypto_auth_hmacsha256(out, pk, len, key);
    return 0;
}

static int mock_counter_read(uint32_t *out)
{
    *out = g_mock_counter;
    return 0;
}

static int mock_counter_inc(uint32_t *out)
{
    g_mock_counter++;
    *out = g_mock_counter;
    return 0;
}

static int mock_se_wipe(void)
{
    g_mock_se_wiped = true;
    return 0;
}

static int mock_uid(uint8_t uid[8])
{
    static const uint8_t u[8] = { 0xC0, 0x1D, 0xFA, 0x01, 0x23, 0x45, 0x67, 0x89 };
    memcpy(uid, u, 8U);
    return 0;
}

static uint64_t mock_uptime(void) { return g_mock_time_ms; }

static int mock_nvs_load(void *out, size_t *len_io)
{
    if (!g_mock_nvs_present) return 1;
    if (*len_io < g_mock_nvs_len) return -1;
    memcpy(out, g_mock_nvs_blob, g_mock_nvs_len);
    *len_io = g_mock_nvs_len;
    return 0;
}

static int mock_nvs_save(const void *in, size_t len)
{
    if (len > sizeof(g_mock_nvs_blob)) return -1;
    memcpy(g_mock_nvs_blob, in, len);
    g_mock_nvs_len = len;
    g_mock_nvs_present = true;
    return 0;
}

static int mock_nvs_erase(void)
{
    memset(g_mock_nvs_blob, 0, sizeof(g_mock_nvs_blob));
    g_mock_nvs_len = 0U;
    g_mock_nvs_present = false;
    return 0;
}

/* =========================================================================
 * 1. Crypto & Official Test Vectors (Keccak-256, BIP-39, BIP-32, SLIP-0010)
 * ========================================================================= */
static void test_crypto_vectors(void)
{
    /* Keccak-256("") == c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470 */
    uint8_t h[32], exp[32];
    cv_keccak256((const uint8_t *)"", 0U, h);
    hex_to_bytes("c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", exp, 32U);
    CHECK(memcmp(h, exp, 32U) == 0);

    /* Keccak-256("transfer(address,uint256)")[0..3] == a9059cbb */
    const char *sig = "transfer(address,uint256)";
    cv_keccak256((const uint8_t *)sig, strlen(sig), h);
    CHECK(h[0] == 0xa9U && h[1] == 0x05U && h[2] == 0x9cU && h[3] == 0xbbU);

    /* Official BIP-39 Test Vector: "abandon ... about" + passphrase "TREZOR" */
    const char *mnem =
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    uint8_t seed[64], exp_seed[64];
    CHECK(cv_bip39_mnemonic_to_seed(mnem, "TREZOR", seed) == CV_CRYPTO_OK);
    hex_to_bytes(
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e5349553"
        "1f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
        exp_seed, 64U);
    CHECK(memcmp(seed, exp_seed, 64U) == 0);

    /* Official BIP-32 Test Vector 1: seed = 000102030405060708090a0b0c0d0e0f (padded/16B) */
    /* Test derivation on 64-byte BIP-39 seed above for BTC m/84'/0'/0'/0/0 */
    uint32_t btc_path[5] = {
        84U | CV_BIP32_HARDENED, 0U | CV_BIP32_HARDENED, 0U | CV_BIP32_HARDENED, 0U, 0U
    };
    cv_hd_key_t k_btc;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_SECP256K1, btc_path, 5U, &k_btc) == CV_CRYPTO_OK);
    CHECK(k_btc.curve == CV_CURVE_SECP256K1 && k_btc.depth == 5U);

    /* SLIP-0010 Ed25519: hardened-only enforced */
    uint32_t sol_bad[4] = { 44U | CV_BIP32_HARDENED, 501U | CV_BIP32_HARDENED, 0U | CV_BIP32_HARDENED, 0U };
    uint32_t sol_ok[4]  = { 44U | CV_BIP32_HARDENED, 501U | CV_BIP32_HARDENED, 0U | CV_BIP32_HARDENED, 0U | CV_BIP32_HARDENED };
    cv_hd_key_t k_sol;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_ED25519, sol_bad, 4U, &k_sol) == CV_CRYPTO_ERR_INVALID_ARG);
    CHECK(cv_hd_derive_path(seed, CV_CURVE_ED25519, sol_ok, 4U, &k_sol) == CV_CRYPTO_OK);

    /* 3-TRNG conditioning & health checks */
    cv_trng_hal_t trng = { .se050_get_random = mock_se050_rng, .atecc_get_random = mock_atecc_rng };
    uint8_t ent[32];
    CHECK(cv_generate_conditioned_entropy(&trng, NULL, 0U, ent, 32U) == CV_CRYPTO_OK);

    g_mock_trng_force_zero = true;
    CHECK(cv_generate_conditioned_entropy(&trng, NULL, 0U, ent, 32U) == CV_CRYPTO_ERR_HEALTH_CHECK);
    g_mock_trng_force_zero = false;

    randombytes_buf(g_mock_dup_sample, 32U);
    g_mock_trng_force_dup = true;
    CHECK(cv_generate_conditioned_entropy(&trng, NULL, 0U, ent, 32U) == CV_CRYPTO_ERR_HEALTH_CHECK);
    g_mock_trng_force_dup = false;

    cv_hd_key_zeroize(&k_btc);
    cv_hd_key_zeroize(&k_sol);
    cv_secure_zeroize(seed, sizeof(seed));
}

/* Previous transaction: one input, a 300-byte script, outputs of 1 and 0.5 BTC. */
static size_t make_prev(uint8_t *b, uint8_t salt)
{
    size_t p = 0U;
    memset(b, 0, 600U);
    b[p] = 2U; p += 4U;
    b[p++] = 1U; memset(b + p, salt, 32U); p += 36U;
    b[p++] = 0xFDU; b[p++] = 0x2CU; b[p++] = 0x01U; p += 300U;
    memset(b + p, 0xFF, 4U); p += 4U;
    b[p++] = 2U;
    const uint64_t a[2] = { 100000000ULL, 50000000ULL };
    for (unsigned i = 0U; i < 2U; i++) {
        for (unsigned j = 0U; j < 8U; j++) { b[p++] = (uint8_t)(a[i] >> (8U * j)); }
        b[p++] = 22U; b[p + 1U] = 20U; p += 22U;
    }
    return p + 4U;
}
/* The table the amounts depend on: sorted by hand-made rules, so check them. */
static void token_table(void)
{
    unsigned usdt_bnb = 0U;
    for (unsigned i = 0U; i < cv_token_count; i++) {
        const cv_token_t *t = &cv_tokens[i];
        CHECK_QUIET(t->net <= 12U && t->decimals <= 24U && t->symbol[0] != '\0' && t->symbol[11] == '\0');
        if (i > 0U) { CHECK_QUIET(t->net > t[-1].net || (t->net == t[-1].net && memcmp(t->address, t[-1].address, 20U) > 0)); }
        for (unsigned j = 0U; j < i; j++) { CHECK_QUIET(cv_tokens[j].net != t->net || strcmp(cv_tokens[j].symbol, t->symbol) != 0); }
        if (t->net == 1U && t->address[0] == 0x55U && t->address[1] == 0xD3U && strcmp(t->symbol, "USDT") == 0) { usdt_bnb += t->decimals; }
    }
    CHECK(cv_token_count > 1000U && usdt_bnb == 18U);
}
static void btc_payment(const cv_coin_adapter_t *btc, const cv_hd_key_t *acct)
{
    uint8_t prev[600], txid[32], tx[256], keep;
    size_t n = make_prev(prev, 7U), p = 0U, sl = CV_MAX_SIG_LEN;
    cv_clear_sign_summary_t s;
    static uint8_t sig[CV_MAX_SIG_LEN];
    crypto_hash_sha256(txid, prev, n); crypto_hash_sha256(txid, txid, 32U);
    memset(tx, 0, sizeof(tx));
    tx[p++] = 1U; tx[p++] = 2U;
    memcpy(tx + p, txid, 32U); p += 32U; p += 4U; tx[p++] = 0U; tx[p++] = 5U; p += 3U;                /* vout 0, key 0/5 */
    memcpy(tx + p, txid, 32U); p += 32U; tx[p] = 1U; p += 4U; tx[p++] = 1U; tx[p++] = 9U; p += 3U;     /* vout 1, key 1/9 */
    tx[p++] = 2U;
    size_t amount_at = p;
    for (unsigned j = 0U; j < 8U; j++) { tx[p++] = (uint8_t)(120000000ULL >> (8U * j)); }
    tx[p++] = 0U; tx[p++] = 34U; tx[p] = 0x51U; tx[p + 1U] = 32U; memset(tx + p + 2U, 0x11, 32U); p += 34U;
    for (unsigned j = 0U; j < 8U; j++) { tx[p++] = (uint8_t)(29999000ULL >> (8U * j)); }
    tx[p++] = 1U; tx[p++] = 3U; p += 3U;

    CHECK(btc->parse_tx(tx, p, &s) != CV_COIN_OK);
    CHECK(btc->parse_keyed(acct, tx, p, &s) == CV_COIN_ERR_BLIND_SIGN_REFUSED);   /* no proof of the amounts */
    CHECK(cv_btc_prev(CV_BTC_PREV_CLEAR | CV_BTC_PREV_START | CV_BTC_PREV_END, 0U, prev, n));
    CHECK(btc->parse_keyed(acct, tx, p, &s) != CV_COIN_OK);                       /* one of two is not enough */
    CHECK(cv_btc_prev(CV_BTC_PREV_START, 1U, prev, 0U));
    for (size_t i = 0U; i < n; i++) { CHECK_QUIET(cv_btc_prev((i + 1U == n) ? CV_BTC_PREV_END : 0U, 0U, prev + i, 1U)); }
    CHECK(btc->parse_keyed(acct, tx, p, &s) == CV_COIN_OK);
    CHECK(strcmp(s.amount, "1.20000000 BTC") == 0 && strcmp(s.fee, "0.00001000 BTC") == 0 && s.warning_flags == 0U);
    CHECK(strcmp(s.network, "Bitcoin") == 0 && strncmp(s.recipient, "bc1pzyg3zyg3zyg3", 16U) == 0);
    /* more than comes in; an extra byte; a second payment instead of change */
    keep = tx[amount_at + 3U]; tx[amount_at + 3U] = 9U; CHECK(btc->parse_keyed(acct, tx, p, &s) != CV_COIN_OK); tx[amount_at + 3U] = keep;
    CHECK(btc->parse_keyed(acct, tx, p + 1U, &s) != CV_COIN_OK && btc->parse_keyed(acct, tx, p - 1U, &s) != CV_COIN_OK);
    CHECK(btc->sign_tx(acct, tx, p, sig, &sl) == CV_COIN_OK && sl == 2U * CV_BTC_SIG_LEN);
    CHECK(btc->sign_tx(acct, tx, p, sig, &sl) != CV_COIN_OK);                     /* amounts are used once */

    /* a changed amount changes the txid, so it no longer matches the input */
    CHECK(cv_btc_prev(CV_BTC_PREV_CLEAR | CV_BTC_PREV_START | CV_BTC_PREV_END, 1U, prev, n));
    prev[n - 4U - 62U + 3U] ^= 1U;
    CHECK(cv_btc_prev(CV_BTC_PREV_START | CV_BTC_PREV_END, 0U, prev, n));
    CHECK(btc->parse_keyed(acct, tx, p, &s) == CV_COIN_ERR_BLIND_SIGN_REFUSED);
    /* cut off, overlong, wanted output missing, witness form */
    CHECK(!cv_btc_prev(CV_BTC_PREV_START | CV_BTC_PREV_END, 0U, prev, n - 1U));
    CHECK(!cv_btc_prev(CV_BTC_PREV_START | CV_BTC_PREV_END, 0U, prev, n + 1U));
    CHECK(!cv_btc_prev(CV_BTC_PREV_START | CV_BTC_PREV_END, 2U, prev, n));
    prev[4] = 0U; CHECK(!cv_btc_prev(CV_BTC_PREV_START | CV_BTC_PREV_END, 0U, prev, n));
    CHECK(!cv_btc_prev(0U, 0U, prev, 1U));
}

/* =========================================================================
 * 2. Coins: BTC / ETH / SOL Clear-Signing + Real Crypto Signing + Exploit Tests
 * ========================================================================= */
static void test_coins_and_signing(void)
{
    CHECK(cv_coin_registry_init() == CV_COIN_OK);
    const cv_coin_adapter_t *btc = cv_coin_find_by_id(CV_COIN_ID_BTC);
    const cv_coin_adapter_t *eth = cv_coin_find_by_id(CV_COIN_ID_ETH);
    const cv_coin_adapter_t *sol = cv_coin_find_by_id(CV_COIN_ID_SOL);
    CHECK(btc && eth && sol);

    uint8_t seed[64];
    CHECK(cv_bip39_mnemonic_to_seed(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "", seed) == CV_CRYPTO_OK);

    /* --- BTC: BIP-84 published addresses, then a full payment --- */
    uint32_t btc84_path[5] = { 84U|CV_BIP32_HARDENED, 0U|CV_BIP32_HARDENED, 0U|CV_BIP32_HARDENED, 0U, 0U };
    cv_hd_key_t k_btc, acct;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_SECP256K1, btc84_path, 5U, &k_btc) == CV_CRYPTO_OK);
    char btc_addr[96];
    CHECK(btc->derive_address(&k_btc, 84U, btc_addr, sizeof(btc_addr)) == CV_COIN_OK);
    CHECK(strcmp(btc_addr, "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu") == 0);
    btc84_path[3] = 1U;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_SECP256K1, btc84_path, 5U, &k_btc) == CV_CRYPTO_OK);
    CHECK(btc->derive_address(&k_btc, 84U, btc_addr, sizeof(btc_addr)) == CV_COIN_OK);
    CHECK(strcmp(btc_addr, "bc1q8c6fshw2dlwun7ekn9qwf37cu2rn755upcp6el") == 0);
    cv_clear_sign_summary_t sum;
    uint8_t sig[CV_MAX_SIG_LEN];
    size_t sig_len = sizeof(sig);
    CHECK(cv_hd_derive_path(seed, CV_CURVE_SECP256K1, btc84_path, 3U, &acct) == CV_CRYPTO_OK);
    btc_payment(btc, &acct);
    token_table();
    CHECK(sodium_is_zero(sig, sizeof(sig)));

    /* --- ETH EIP-1559 + ERC-20 + uint256 Spoofing Prevention --- */
    uint32_t eth_path[5] = { 44U|CV_BIP32_HARDENED, 60U|CV_BIP32_HARDENED, 0U|CV_BIP32_HARDENED, 0U, 0U };
    cv_hd_key_t k_eth;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_SECP256K1, eth_path, 5U, &k_eth) == CV_CRYPTO_OK);
    char eth_addr[64];
    CHECK(eth->derive_address(&k_eth, 0U, eth_addr, sizeof(eth_addr)) == CV_COIN_OK);
    CHECK(strcmp(eth_addr, "0x9858EfFD232B4033E47d90003D41EC34EcaEda94") == 0);

    /* Build valid EIP-1559 native ETH TX with > UINT64_MAX wei (25 ETH = 0x015af1d78b58c40000, 9 bytes!) */
    uint8_t eth_tx[128];
    size_t p = 0U;
    eth_tx[p++] = 0x02U;
    eth_tx[p++] = 0xF8U; /* placeholder long list */
    eth_tx[p++] = 0x00U; /* placeholder len */
    size_t lstart = p;
    eth_tx[p++] = 0x01U; /* chain_id = 1 */
    eth_tx[p++] = 0x80U; /* nonce = 0 */
    eth_tx[p++] = 0x84U; eth_tx[p++] = 0x3b; eth_tx[p++] = 0x9a; eth_tx[p++] = 0xca; eth_tx[p++] = 0x00; /* 1 gwei */
    eth_tx[p++] = 0x84U; eth_tx[p++] = 0x77; eth_tx[p++] = 0x35; eth_tx[p++] = 0x94; eth_tx[p++] = 0x00; /* 2 gwei */
    eth_tx[p++] = 0x82U; eth_tx[p++] = 0x52; eth_tx[p++] = 0x08; /* gas = 21000 */
    eth_tx[p++] = 0x94U; /* to (20B) */
    for (int i = 0; i < 20; i++) eth_tx[p++] = (uint8_t)(0x11 + i);
    /* value = 25 ETH = 25 * 10^18 = 0x015af1d78b58c40000 (9 bytes, > UINT64_MAX!) */
    const uint8_t val25[9] = { 0x01, 0x5a, 0xf1, 0xd7, 0x8b, 0x58, 0xc4, 0x00, 0x00 };
    eth_tx[p++] = 0x89U;
    memcpy(eth_tx + p, val25, 9U); p += 9U;
    eth_tx[p++] = 0x80U; /* empty data */
    eth_tx[p++] = 0xC0U; /* empty access_list */
    size_t body_len = p - lstart;
    if (body_len < 56U) {
        /* Shift left by 1 for canonical short list prefix */
        memmove(eth_tx + 2U, eth_tx + 3U, body_len);
        eth_tx[1] = (uint8_t)(0xC0U + body_len);
        p -= 1U;
    } else {
        eth_tx[2] = (uint8_t)body_len;
    }

    CHECK(eth->parse_tx(eth_tx, p, &sum) == CV_COIN_OK);
    /* CRITICAL VERIFICATION: 25 ETH MUST display as "25.0 ETH", NOT truncated! */
    CHECK(strcmp(sum.amount, "25.0 ETH") == 0);
    CHECK(strcmp(sum.fee, "Max 0.000042 ETH") == 0);

    /* Reject trailing byte after RLP */
    eth_tx[p] = 0x00U;
    CHECK(eth->parse_tx(eth_tx, p + 1U, &sum) == CV_COIN_ERR_PARSE_FAIL);

    /* Real EIP-1559 recoverable ECDSA signing */
    sig_len = sizeof(sig);
    CHECK(eth->sign_tx(&k_eth, eth_tx, p, sig, &sig_len) == CV_COIN_OK);
    CHECK(sig_len == 65U && (sig[64] == 0U || sig[64] == 1U));

    /* --- SOL Ed25519 --- */
    uint32_t sol_path[4] = { 44U|CV_BIP32_HARDENED, 501U|CV_BIP32_HARDENED, 0U|CV_BIP32_HARDENED, 0U|CV_BIP32_HARDENED };
    cv_hd_key_t k_sol;
    CHECK(cv_hd_derive_path(seed, CV_CURVE_ED25519, sol_path, 4U, &k_sol) == CV_CRYPTO_OK);
    char sol_addr[64];
    CHECK(sol->derive_address(&k_sol, 0U, sol_addr, sizeof(sol_addr)) == CV_COIN_OK);
    CHECK(strlen(sol_addr) >= 32U && strlen(sol_addr) <= 44U);

    uint8_t sol_tx[200];
    size_t sp = 0U;
    sol_tx[sp++] = 1U; /* num_req_sigs */
    sol_tx[sp++] = 0U; /* num_ro_signed */
    sol_tx[sp++] = 1U; /* num_ro_unsigned */
    sol_tx[sp++] = 3U; /* num_accts */
    memset(sol_tx + sp, 0x11, 32U); sp += 32U; /* acct 0: from */
    memset(sol_tx + sp, 0x22, 32U); sp += 32U; /* acct 1: to */
    memset(sol_tx + sp, 0x00, 32U); sp += 32U; /* acct 2: SystemProgram */
    memset(sol_tx + sp, 0x33, 32U); sp += 32U; /* recent_blockhash */
    sol_tx[sp++] = 1U; /* ix_count */
    sol_tx[sp++] = 2U; /* prog_idx = SystemProgram */
    sol_tx[sp++] = 2U; /* ix_acct_count = 2 */
    sol_tx[sp++] = 0U; /* src_idx */
    sol_tx[sp++] = 1U; /* dest_idx */
    sol_tx[sp++] = 12U; /* data_len */
    sol_tx[sp++] = 2U; sol_tx[sp++] = 0U; sol_tx[sp++] = 0U; sol_tx[sp++] = 0U; /* opcode = 2 */
    uint64_t lamports = 1500000000ULL; /* 1.5 SOL */
    for (int i = 0; i < 8; i++) sol_tx[sp++] = (uint8_t)((lamports >> (i * 8)) & 0xFFU);

    CHECK(sol->parse_tx(sol_tx, sp, &sum) == CV_COIN_OK);
    CHECK(strcmp(sum.amount, "1.500000000 SOL") == 0);
    /* Reject trailing byte */
    sol_tx[sp] = 0xAAU;
    CHECK(sol->parse_tx(sol_tx, sp + 1U, &sum) == CV_COIN_ERR_PARSE_FAIL);

    /* Sign & verify with libsodium Ed25519 */
    sig_len = sizeof(sig);
    CHECK(sol->sign_tx(&k_sol, sol_tx, sp, sig, &sig_len) == CV_COIN_OK);
    CHECK(sig_len == 64U);
    uint8_t pk[32], sk[64];
    CHECK(crypto_sign_ed25519_seed_keypair(pk, sk, k_sol.privkey) == 0);
    CHECK(crypto_sign_ed25519_verify_detached(sig, sol_tx, sp, pk) == 0);
    cv_secure_zeroize(sk, sizeof(sk));

    cv_hd_key_zeroize(&k_btc);
    cv_hd_key_zeroize(&k_eth);
    cv_hd_key_zeroize(&k_sol);
    cv_secure_zeroize(seed, sizeof(seed));
}

/* =========================================================================
 * 3. PIN Vault: AES-256-GCM, Counter-Before-Verify, Reboot Backoff, 8-Fail Wipe
 * ========================================================================= */
static void test_pin_vault(void)
{
    static cv_trng_hal_t trng;
    trng = (cv_trng_hal_t) { .se050_get_random = mock_se050_rng, .atecc_get_random = mock_atecc_rng };
    static cv_vault_hal_t hal;                      /* later tests lock wallets through it */
    hal = (cv_vault_hal_t){
        .se050_derive_secret    = mock_se050_derive,
        .atecc_derive_secret    = mock_atecc_derive,
        .atecc_read_pin_counter = mock_counter_read,
        .atecc_inc_pin_counter  = mock_counter_inc,
        .se_wipe_slots          = mock_se_wipe,
        .get_device_uid         = mock_uid,
        .get_uptime_ms          = mock_uptime,
        .trng                   = &trng,
        .nvs_load_blob          = mock_nvs_load,
        .nvs_save_blob          = mock_nvs_save,
        .nvs_erase              = mock_nvs_erase,
        .se_enroll              = NULL
    };

    g_mock_counter = 100U;
    g_mock_time_ms = 10000U;
    mock_nvs_erase();
    g_mock_se_wiped = false;

    CHECK(cv_vault_init(&hal) == CV_VAULT_OK);
    CHECK(!cv_vault_is_provisioned());

    cv_secret_t master, opened;
    randombytes_buf(&master, sizeof(master));

    CHECK(cv_vault_provision("12345678", 8U, &master) == CV_VAULT_OK);
    CHECK(cv_vault_is_provisioned());

    /* Valid unlock */
    uint32_t rem = 0U, backoff = 0U;
    CHECK(cv_vault_unlock("12345678", 8U, &opened, &rem, &backoff) == CV_VAULT_OK);
    CHECK(memcmp(&master, &opened, sizeof(master)) == 0);
    CHECK(rem == CV_PIN_MAX_ATTEMPTS && backoff == 0U);
    CHECK(g_mock_counter == 101U); /* Counter incremented even on valid unlock */

    /* Wrong PIN #1 -> 1000 ms backoff */
    CHECK(cv_vault_unlock("00000000", 8U, &opened, &rem, &backoff) == CV_VAULT_ERR_WRONG_PIN);
    CHECK(rem == 7U && backoff == 1000U);

    /* Immediate retry blocked by backoff */
    CHECK(cv_vault_unlock("12345678", 8U, &opened, &rem, &backoff) == CV_VAULT_ERR_BACKOFF_ACTIVE);

    /* Simulate reboot (cv_vault_init resets RAM backoff, uptime resets to 100 ms):
     * Reboot backoff MUST still block until >= 1000 ms! */
    g_mock_time_ms = 100U;
    CHECK(cv_vault_init(&hal) == CV_VAULT_OK);
    CHECK(cv_vault_unlock("12345678", 8U, &opened, &rem, &backoff) == CV_VAULT_ERR_BACKOFF_ACTIVE);

    /* Fail 7 more times (total 8) -> automatic cryptographic wipe */
    for (uint32_t attempt = 2U; attempt <= 8U; attempt++) {
        g_mock_time_ms += 120000U;
        cv_vault_err_t rc = cv_vault_unlock("99999999", 8U, &opened, &rem, &backoff);
        if (attempt < 8U) {
            CHECK(rc == CV_VAULT_ERR_WRONG_PIN);
            CHECK(rem == CV_PIN_MAX_ATTEMPTS - attempt);
        } else {
            CHECK(rc == CV_VAULT_ERR_WIPED);
            CHECK(rem == 0U);
            CHECK(!cv_vault_is_provisioned());
            CHECK(g_mock_se_wiped);
        }
    }

    /* Power-cut-after-8th-increment attack: hardware counter jumps +8 externally */
    g_mock_se_wiped = false;
    g_mock_time_ms = 500000U;
    CHECK(cv_vault_provision("65432110", 8U, &master) == CV_VAULT_OK);
    g_mock_counter += 8U;
    /* Even with the CORRECT PIN, pre-check MUST wipe immediately! */
    CHECK(cv_vault_unlock("65432110", 8U, &opened, &rem, &backoff) == CV_VAULT_ERR_WIPED);
    CHECK(!cv_vault_is_provisioned() && g_mock_se_wiped);

    cv_secure_zeroize(&master, sizeof(master));
    cv_secure_zeroize(&opened, sizeof(opened));
}

/* =========================================================================
 * 4. Wire Protocol v1 + ATECC608B framing
 * ========================================================================= */
static void test_wire_and_atecc(void)
{
    /* Multi-packet Wire Protocol v1 encode & reassemble */
    uint8_t payload[200];
    for (size_t i = 0; i < sizeof(payload); i++) payload[i] = (uint8_t)(i & 0xFFU);
    uint8_t pkts[8 * CV_WIRE_PKT_SIZE];
    size_t npkts = 0U;
    CHECK(cv_wire_encode_packets(CV_CMD_SIGN_TX, CV_WIRE_FLAG_NONE, payload, sizeof(payload),
                                 pkts, 8U, &npkts) == CV_WIRE_OK);
    CHECK(npkts == 4U);

    cv_wire_reasm_t r;
    cv_wire_reasm_reset(&r);
    cv_wire_msg_t msg;
    for (size_t i = 0; i < npkts; i++) {
        cv_wire_err_t rc = cv_wire_reasm_feed(&r, pkts + (i * CV_WIRE_PKT_SIZE),
                                              CV_WIRE_PKT_SIZE, 1000U + i, &msg);
        CHECK(rc == ((i + 1U == npkts) ? CV_WIRE_OK : CV_WIRE_MORE));
    }
    CHECK(msg.cmd_id == CV_CMD_SIGN_TX && msg.payload_len == sizeof(payload));
    CHECK(memcmp(msg.payload, payload, sizeof(payload)) == 0);

    /* Corrupt 1 bit -> CRC-32 failure */
    pkts[CV_WIRE_PKT_SIZE + 10U] ^= 0x01U;
    cv_wire_reasm_reset(&r);
    cv_wire_err_t crc_rc = CV_WIRE_MORE;
    for (size_t i = 0; i < npkts; i++) {
        crc_rc = cv_wire_reasm_feed(&r, pkts + (i * CV_WIRE_PKT_SIZE),
                                    CV_WIRE_PKT_SIZE, 2000U + i, &msg);
    }
    CHECK(crc_rc == CV_WIRE_ERR_BAD_CRC);

    /* ATECC608B framing: documented Info command 07 30 00 00 00 has CRC 03 5D */
    const uint8_t info[5] = { 0x07U, 0x30U, 0x00U, 0x00U, 0x00U };
    CHECK(atecc_crc(info, sizeof(info)) == 0x5D03U);
    const uint8_t awake[4] = { 0x04U, 0x11U, 0x33U, 0x43U };
    CHECK(atecc_check(awake, 4U) == 0);
    const uint8_t bad[4] = { 0x04U, 0x11U, 0x33U, 0x42U };
    CHECK(atecc_check(bad, 4U) != 0);
}

/* =========================================================================
 * 5. Wallet FSM Security Invariants
 * ========================================================================= */
static int g_fsm_sig_count = 0;
static int g_fsm_err_count = 0;
static void cb_sig(uint16_t cid, const uint8_t *s, size_t l) { (void)cid; (void)s; (void)l; g_fsm_sig_count++; }
static void cb_err(int e, const char *r) { (void)e; (void)r; g_fsm_err_count++; }

static void test_fsm_invariants(void)
{
    cv_fsm_callbacks_t cb = { .host_send_signature = cb_sig, .host_send_error = cb_err };
    cv_wallet_fsm_t fsm;
    cv_fsm_init(&fsm, &cb);
    CHECK(fsm.state == CV_STATE_BOOT_VERIFY);

    /* SECURITY FIX CHECK: CV_EVT_LOCK_NOW MUST NOT escape BOOT_VERIFY halt! */
    cv_fsm_event_t e = { .type = CV_EVT_BOOT_FAIL, .now_ms = 100U };
    cv_fsm_handle_event(&fsm, &e);
    CHECK(fsm.state == CV_STATE_BOOT_VERIFY);

    e.type = CV_EVT_LOCK_NOW;
    cv_fsm_handle_event(&fsm, &e);
    CHECK(fsm.state == CV_STATE_BOOT_VERIFY);
}


/* =========================================================================
 * 6. MIT trezor-crypto BIP-39 (2048-word), Passphrase Hidden Wallets &
 *    SLIP-39 Shamir Secret Sharing (2-of-3 & 3-of-5 + Tamper Rejection)
 * ========================================================================= */
static void test_trezor_bip39_passphrase_and_slip39(void)
{
    /* Official BIP-39 Test Vector: 16 zero bytes -> "abandon ... about" */
    uint8_t zero16[16];
    memset(zero16, 0, sizeof(zero16));
    char mnem[CV_BIP39_MAX_MNEMONIC_LEN];
    CHECK(cv_bip39_generate_mnemonic(zero16, sizeof(zero16), mnem, sizeof(mnem)) == CV_CRYPTO_OK);
    CHECK(strcmp(mnem,
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about") == 0);
    CHECK(cv_bip39_validate_mnemonic(mnem) == CV_CRYPTO_OK);

    /* Corrupted checksum MUST fail validation */
    CHECK(cv_bip39_validate_mnemonic(
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon")
        == CV_CRYPTO_ERR_BIP39_INVALID);

    /* 24-word (256-bit) BIP-39 mnemonic generation & validation */
    uint8_t ent32[32];
    randombytes_buf(ent32, sizeof(ent32));
    CHECK(cv_bip39_generate_mnemonic(ent32, sizeof(ent32), mnem, sizeof(mnem)) == CV_CRYPTO_OK);
    CHECK(cv_bip39_validate_mnemonic(mnem) == CV_CRYPTO_OK);

    /* BIP-39 Passphrase / Hidden Wallet + immediate passphrase RAM zeroization */
    uint8_t std_seed[64], hidden_seed[64];
    char pass_buf[32];
    strcpy(pass_buf, "ColdVaultHidden42");
    CHECK(cv_bip39_derive_wallet_seed(mnem, NULL, 0U, false, std_seed) == CV_CRYPTO_OK);
    CHECK(cv_bip39_derive_wallet_seed(mnem, pass_buf, sizeof(pass_buf), true, hidden_seed) == CV_CRYPTO_OK);
    CHECK(memcmp(std_seed, hidden_seed, 64U) != 0);
    /* Verify passphrase buffer was completely wiped to 0x00 */
    uint8_t pass_or = 0U;
    for (size_t i = 0U; i < sizeof(pass_buf); i++) pass_or |= (uint8_t)pass_buf[i];
    CHECK(pass_or == 0U);

    /* SLIP-39 Shamir Backup: 2-of-3 split & recovery on 128-bit secret */
    cv_trng_hal_t trng = { .se050_get_random = mock_se050_rng, .atecc_get_random = mock_atecc_rng };
    uint8_t secret16[16], recovered[32];
    size_t rec_len = 0U;
    randombytes_buf(secret16, sizeof(secret16));

    char shares3[3][CV_SLIP39_MAX_MNEMONIC_LEN];
    CHECK(cv_slip39_split(&trng, secret16, 16U, "", 2U, 3U, shares3) == CV_CRYPTO_OK);

    /* Recover from any 2-of-3 pair: {0,1}, {1,2}, {0,2} */
    const char *pair01[2] = { shares3[0], shares3[1] };
    const char *pair12[2] = { shares3[1], shares3[2] };
    const char *pair02[2] = { shares3[0], shares3[2] };
    CHECK(cv_slip39_combine(pair01, 2U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_OK);
    CHECK(rec_len == 16U && memcmp(recovered, secret16, 16U) == 0);
    CHECK(cv_slip39_combine(pair12, 2U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_OK);
    CHECK(rec_len == 16U && memcmp(recovered, secret16, 16U) == 0);
    CHECK(cv_slip39_combine(pair02, 2U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_OK);
    CHECK(rec_len == 16U && memcmp(recovered, secret16, 16U) == 0);

    /* Reject insufficient shares (1 of 2), duplicate shares, and tampered word (RS1024) */
    const char *only1[1] = { shares3[0] };
    CHECK(cv_slip39_combine(only1, 1U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_ERR_SLIP39_INVALID);
    const char *dup00[2] = { shares3[0], shares3[0] };
    CHECK(cv_slip39_combine(dup00, 2U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_ERR_SLIP39_INVALID);

    char tampered[CV_SLIP39_MAX_MNEMONIC_LEN];
    strcpy(tampered, shares3[1]);
    /* Flip first word to a different valid SLIP-39 word ("academic" vs "acid") */
    char *sp = strchr(tampered, ' ');
    CHECK(sp != NULL);
    char bad_share[CV_SLIP39_MAX_MNEMONIC_LEN];
    snprintf(bad_share, sizeof(bad_share), "%s%s",
             (strncmp(tampered, "academic ", 9U) == 0) ? "acid" : "academic", sp);
    const char *bad_pair[2] = { shares3[0], bad_share };
    CHECK(cv_slip39_combine(bad_pair, 2U, "", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_ERR_SLIP39_INVALID);

    /* SLIP-39 Shamir Backup: 3-of-5 on 256-bit secret WITH passphrase */
    uint8_t secret32[32];
    randombytes_buf(secret32, sizeof(secret32));
    char shares5[5][CV_SLIP39_MAX_MNEMONIC_LEN];
    CHECK(cv_slip39_split(&trng, secret32, 32U, "shamir-pass", 3U, 5U, shares5) == CV_CRYPTO_OK);
    const char *tri[3] = { shares5[0], shares5[2], shares5[4] };
    CHECK(cv_slip39_combine(tri, 3U, "shamir-pass", recovered, sizeof(recovered), &rec_len) == CV_CRYPTO_OK);
    CHECK(rec_len == 32U && memcmp(recovered, secret32, 32U) == 0);

    cv_secure_zeroize(mnem, sizeof(mnem));
    cv_secure_zeroize(std_seed, sizeof(std_seed));
    cv_secure_zeroize(hidden_seed, sizeof(hidden_seed));
    cv_secure_zeroize(secret16, sizeof(secret16));
    cv_secure_zeroize(secret32, sizeof(secret32));
    cv_secure_zeroize(recovered, sizeof(recovered));
}

/* =========================================================================
 * 7. Trezor-Style Simple 240x240 ST7789 UX Flow (Clear-Sign & Setup)
 * ========================================================================= */
static void test_trezor_ui_flow(void)
{
    /* Standard clear-sign flow: 4 screens (Recipient -> Amount -> Fee -> Hold SW3) */
    cv_clear_sign_summary_t sum;
    memset(&sum, 0, sizeof(sum));
    snprintf(sum.network, sizeof(sum.network), "Bitcoin SegWit");
    snprintf(sum.token_symbol, sizeof(sum.token_symbol), "BTC");
    snprintf(sum.recipient, sizeof(sum.recipient), "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4");
    snprintf(sum.amount, sizeof(sum.amount), "0.50000000 BTC");
    snprintf(sum.fee, sizeof(sum.fee), "1500 sats");

    cv_ui_tx_flow_t flow;
    CHECK(cv_ui_tx_flow_build(&flow, &sum));
    CHECK(flow.screen_count == 4U);
    CHECK(strcmp(cv_ui_tx_flow_current(&flow)->title, "1. Recipient") == 0);

    /* Early SW3 hold before viewing all screens MUST be rejected */
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_CONFIRM_HOLD, 2000U));

    /* Scroll: Recipient -> Amount -> Fee -> Hold SW3 */
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_DOWN, 0U));
    CHECK(strcmp(cv_ui_tx_flow_current(&flow)->title, "2. Amount") == 0);
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_DOWN, 0U));
    CHECK(strcmp(cv_ui_tx_flow_current(&flow)->title, "3. Network Fee") == 0);
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_DOWN, 0U));
    CHECK(cv_ui_tx_flow_current(&flow)->is_sign_confirm);

    /* Short hold (< 1500 ms) rejected; >= 1500 ms approved */
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_CONFIRM_HOLD, 1499U));
    CHECK(cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_CONFIRM_HOLD, 1500U));

    /* Warning screens prepended for UNLIMITED_APPROVAL + HIGH_FEE */
    sum.warning_flags = CV_WARN_UNLIMITED_APPROVAL | CV_WARN_HIGH_FEE;
    CHECK(cv_ui_tx_flow_build(&flow, &sum));
    CHECK(flow.screen_count == 6U);
    CHECK(cv_ui_tx_flow_current(&flow)->style == CV_UI_STYLE_DANGER);

    /* Blind-sign blocked: single refusal screen, SW3 hold ALWAYS rejected */
    sum.warning_flags = CV_WARN_BLIND_SIGN_BLOCKED;
    CHECK(cv_ui_tx_flow_build(&flow, &sum));
    CHECK(flow.screen_count == 1U && flow.blind_sign_blocked);
    CHECK(!cv_ui_tx_flow_on_button(&flow, CV_UI_BTN_CONFIRM_HOLD, 5000U));

    /* Simple Setup Flow: SLIP-39 2-of-3 -> words -> verify 3 -> PIN -> Passphrase ON -> Complete */
    cv_ui_setup_flow_t setup;
    cv_ui_screen_t scr;
    cv_ui_setup_init(&setup);
    cv_ui_setup_select_mode(&setup, CV_SETUP_MODE_SLIP39_2OF3);
    CHECK(setup.step == CV_SETUP_STEP_SHOW_WORDS && setup.total_shares == 3U && setup.total_words == 20U);
    cv_ui_setup_render(&setup, "academic", &scr);
    CHECK(strstr(scr.title, "Share 1/3") != NULL);

    /* Walk all 3 * 20 words */
    for (int i = 0; i < 60; i++) {
        cv_ui_setup_on_button(&setup, CV_UI_BTN_DOWN);
    }
    CHECK(setup.step == CV_SETUP_STEP_VERIFY_WORDS);
    cv_ui_setup_mark_word_verified(&setup);
    cv_ui_setup_mark_word_verified(&setup);
    cv_ui_setup_mark_word_verified(&setup);
    CHECK(setup.step == CV_SETUP_STEP_SET_PIN);
    cv_ui_setup_mark_pin_set(&setup);
    CHECK(setup.step == CV_SETUP_STEP_PASSPHRASE_TOGGLE && !setup.passphrase_enabled);
    cv_ui_setup_on_button(&setup, CV_UI_BTN_DOWN); /* Toggle Passphrase ON */
    CHECK(setup.passphrase_enabled);
    cv_ui_setup_on_button(&setup, CV_UI_BTN_CONFIRM_SHORT);
    CHECK(setup.step == CV_SETUP_STEP_COMPLETE);
}


/* =========================================================================
 * 8. Interactive First-Time Setup, Seed Verification & Blind PIN Matrix
 * ========================================================================= */
static void find_pin_positions(const cv_pin_matrix_t *m, const char *pin, uint8_t *pos_out)
{
    size_t len = strlen(pin);
    for (size_t i = 0U; i < len; i++) {
        uint8_t d = (uint8_t)(pin[i] - '0');
        bool found = false;
        for (uint8_t slot = 0U; slot < CV_PIN_MATRIX_KEYS; slot++) {
            if (m->digits[slot] == d) {
                pos_out[i] = slot;
                found = true;
                break;
            }
        }
        CHECK(found);
    }
}

static bool is_all_zero(const void *buf, size_t len)
{
    const uint8_t *b = (const uint8_t *)buf;
    for (size_t i = 0U; i < len; i++) {
        if (b[i] != 0U) {
            return false;
        }
    }
    return true;
}

static void test_interactive_setup_and_blind_pin(void)
{
    cv_trng_hal_t trng = { mock_se050_rng, mock_atecc_rng };

    /* 1. Wire protocol uninitialized command gating */
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_PING));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_SETUP_STATUS));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_SETUP_START));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_SETUP_SEED_PAGE));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_SETUP_VERIFY_CHALLENGE));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_SETUP_VERIFY_ANSWER));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_PIN_MATRIX_START));
    CHECK(cv_wire_cmd_allowed_uninitialized(CV_CMD_PIN_MATRIX_SUBMIT));
    CHECK(!cv_wire_cmd_allowed_uninitialized(CV_CMD_LIST_COINS));
    CHECK(!cv_wire_cmd_allowed_uninitialized(CV_CMD_GET_PUBKEY));
    CHECK(!cv_wire_cmd_allowed_uninitialized(CV_CMD_SIGN_TX));
    CHECK(!cv_wire_cmd_allowed_uninitialized(CV_CMD_OTA_BEGIN));

    /* Wire payload decoders */
    uint8_t u8 = 0U;
    uint8_t pos_dec[8];
    size_t pos_dec_len = 0U;
    uint8_t start_p[1] = { 0U };
    CHECK(cv_wire_decode_setup_start(start_p, 1U, &u8) == CV_WIRE_OK && u8 == 0U);
    uint8_t bad_start[1] = { 9U };
    CHECK(cv_wire_decode_setup_start(bad_start, 1U, &u8) == CV_WIRE_ERR_INVALID_ARG);
    uint8_t ans_ok[1] = { 3U };
    uint8_t ans_bad[1] = { 4U };
    CHECK(cv_wire_decode_verify_answer(ans_ok, 1U, &u8) == CV_WIRE_OK && u8 == 3U);
    CHECK(cv_wire_decode_verify_answer(ans_bad, 1U, &u8) == CV_WIRE_ERR_INVALID_ARG);
    uint8_t pin_p[6] = { 1U, 4U, 0U, 9U, 3U, 5U };
    CHECK(cv_wire_decode_pin_matrix_submit(pin_p, 6U, &u8, pos_dec, &pos_dec_len) == CV_WIRE_OK);
    CHECK(u8 == 1U && pos_dec_len == 4U && pos_dec[1] == 9U);
    uint8_t pin_short[5] = { 1U, 3U, 0U, 1U, 2U };
    CHECK(cv_wire_decode_pin_matrix_submit(pin_short, 5U, &u8, pos_dec, &pos_dec_len) == CV_WIRE_ERR_INVALID_ARG);
    uint8_t pin_badpos[6] = { 1U, 4U, 0U, 10U, 3U, 5U };
    CHECK(cv_wire_decode_pin_matrix_submit(pin_badpos, 6U, &u8, pos_dec, &pos_dec_len) == CV_WIRE_ERR_INVALID_ARG);

    /* 2. Blind PIN matrix bijection, 4-8 digit bounds & immediate zeroization */
    cv_pin_matrix_t m;
    CHECK(cv_pin_matrix_generate(&m, CV_PIN_PURPOSE_SETUP_NEW, &trng));
    uint16_t seen_mask = 0U;
    for (uint8_t i = 0U; i < CV_PIN_MATRIX_KEYS; i++) {
        CHECK(m.digits[i] < 10U);
        seen_mask |= (uint16_t)(1U << m.digits[i]);
    }
    CHECK(seen_mask == 0x03FFU); /* Exact bijection of 0..9 */

    cv_ui_screen_t pin_scr;
    cv_pin_matrix_render(&m, &pin_scr);
    CHECK(strstr(pin_scr.title, "Set New PIN") != NULL);

    uint8_t tap_pos[8];
    find_pin_positions(&m, "49204920", tap_pos);
    char decoded[16];
    CHECK(cv_pin_matrix_decode(&m, tap_pos, 8U, decoded, sizeof(decoded)));
    CHECK(strcmp(decoded, "49204920") == 0);
    /* Matrix MUST be zeroized immediately after decode */
    CHECK(!m.active && is_all_zero(&m, sizeof(m)));
    cv_memzero(decoded, sizeof(decoded));

    /* Reject <8 or >50 digits and still wipe matrix */
    CHECK(cv_pin_matrix_generate(&m, CV_PIN_PURPOSE_UNLOCK, &trng));
    uint8_t too_short[7] = { 0U, 1U, 2U, 3U, 4U, 5U, 6U };
    CHECK(!cv_pin_matrix_decode(&m, too_short, 7U, decoded, sizeof(decoded)));
    CHECK(!m.active && is_all_zero(&m, sizeof(m)));

    CHECK(cv_pin_matrix_generate(&m, CV_PIN_PURPOSE_UNLOCK, &trng));
    uint8_t too_long[51] = { 0U };
    CHECK(!cv_pin_matrix_decode(&m, too_long, 51U, decoded, sizeof(decoded)));
    CHECK(!m.active && is_all_zero(&m, sizeof(m)));

    /* 3. Full FSM First-Time Setup Gate -> Seed View -> 3-Word Verify -> Blind PIN -> Unlock */
    g_mock_counter = 0U;
    g_mock_time_ms = 50000U;
    g_mock_nvs_present = false;
    cv_vault_hal_t vhal = {
        mock_se050_derive, mock_atecc_derive,
        mock_counter_read, mock_counter_inc,
        mock_se_wipe, mock_uid, mock_uptime, &trng,
        mock_nvs_load, mock_nvs_save, mock_nvs_erase, NULL,
        NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL
    };
    CHECK(cv_vault_init(&vhal) == CV_VAULT_OK);

    g_fsm_err_count = 0;
    cv_fsm_callbacks_t cbs = { NULL, NULL, cb_sig, cb_err };
    cv_wallet_fsm_t fsm;
    cv_fsm_init(&fsm, &cbs);

    cv_fsm_event_t boot_ok;
    memset(&boot_ok, 0, sizeof(boot_ok));
    boot_ok.type = CV_EVT_BOOT_OK;
    boot_ok.now_ms = g_mock_time_ms;
    cv_fsm_handle_event(&fsm, &boot_ok);
    CHECK(fsm.state == CV_STATE_ONBOARDING);
    CHECK(!cv_fsm_is_wallet_ready(&fsm));

    /* Wallet TX request MUST be blocked while uninitialized */
    cv_tx_request_t dummy_tx;
    memset(&dummy_tx, 0, sizeof(dummy_tx));
    cv_fsm_event_t tx_evt;
    memset(&tx_evt, 0, sizeof(tx_evt));
    tx_evt.type = CV_EVT_HOST_TX_REQUEST;
    tx_evt.data.tx_req = &dummy_tx;
    cv_fsm_handle_event(&fsm, &tx_evt);
    CHECK(g_fsm_err_count == 1 && fsm.state == CV_STATE_ONBOARDING);

    /* Cannot start PIN matrix before seed is verified */
    CHECK(!cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_SETUP_NEW, &trng));

    /* Step 1 & 2: Start 12-word BIP-39 setup & mark seed viewed */
    CHECK(cv_fsm_setup_start(&fsm, CV_SETUP_MODE_BIP39_12, &trng));
    CHECK(fsm.onboarding_mnemonic[0] != '\0');
    CHECK(cv_bip39_validate_mnemonic(fsm.onboarding_mnemonic) == CV_CRYPTO_OK);
    CHECK(cv_fsm_setup_mark_seed_viewed(&fsm, &trng));
    CHECK(fsm.seed_verify.active && fsm.seed_verify.total_words == 12U);

    /* Verify 3 challenge positions are distinct and in 1..12 */
    CHECK(fsm.seed_verify.challenge_positions[0] != fsm.seed_verify.challenge_positions[1]);
    CHECK(fsm.seed_verify.challenge_positions[1] != fsm.seed_verify.challenge_positions[2]);
    CHECK(fsm.seed_verify.challenge_positions[0] != fsm.seed_verify.challenge_positions[2]);
    uint8_t pos1 = cv_seed_verify_current_position_1based(&fsm.seed_verify);
    CHECK(pos1 >= 1U && pos1 <= 12U);

    /* Verify 4 candidate words are all distinct */
    for (size_t i = 0U; i < CV_SEED_VERIFY_OPTIONS; i++) {
        for (size_t j = i + 1U; j < CV_SEED_VERIFY_OPTIONS; j++) {
            CHECK(strcmp(fsm.seed_verify.options[i], fsm.seed_verify.options[j]) != 0);
        }
    }
    cv_ui_screen_t ver_scr;
    cv_seed_verify_render(&fsm.seed_verify, &ver_scr);
    CHECK(strstr(ver_scr.title, "Word #") != NULL);

    /* Wrong answer fails and sends user back to re-view seed */
    uint8_t wrong_opt = (uint8_t)((fsm.seed_verify.correct_option_idx + 1U) % 4U);
    bool all_passed = false;
    CHECK(!cv_fsm_setup_submit_verify(&fsm, wrong_opt, &trng, &all_passed));
    CHECK(!all_passed && !fsm.setup_verified && fsm.setup_flow.step == CV_SETUP_STEP_SHOW_WORDS);

    /* Re-view seed and pass all 3 random word challenges */
    CHECK(cv_fsm_setup_mark_seed_viewed(&fsm, &trng));
    for (unsigned int r = 0U; r < CV_SEED_VERIFY_ROUNDS; r++) {
        uint8_t right_opt = fsm.seed_verify.correct_option_idx;
        CHECK(cv_fsm_setup_submit_verify(&fsm, right_opt, &trng, &all_passed));
        if (r < 2U) {
            CHECK(!all_passed);
        } else {
            CHECK(all_passed);
        }
    }
    CHECK(fsm.setup_verified && fsm.setup_flow.step == CV_SETUP_STEP_SET_PIN);
    CHECK(fsm.pin_matrix.active && fsm.pin_matrix.purpose == CV_PIN_PURPOSE_SETUP_NEW);

    /* Step 4: Blind PIN setup — test mismatch first, then valid 6-digit PIN */
    uint8_t first_digits[10];
    memcpy(first_digits, fsm.pin_matrix.digits, 10U);
    find_pin_positions(&fsm.pin_matrix, "24681024", tap_pos);
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_SETUP_NEW, tap_pos, 8U,
                                   &trng, g_mock_time_ms, NULL, NULL) == CV_VAULT_OK);
    CHECK(fsm.pin_matrix.active && fsm.pin_matrix.purpose == CV_PIN_PURPOSE_SETUP_CONFIRM);

    /* Submit mismatching confirmation PIN -> rejected, resets to SETUP_NEW */
    find_pin_positions(&fsm.pin_matrix, "11111111", tap_pos);
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_SETUP_CONFIRM, tap_pos, 8U,
                                   &trng, g_mock_time_ms, NULL, NULL) == CV_VAULT_ERR_WRONG_PIN);
    CHECK(is_all_zero(fsm.pending_pin, sizeof(fsm.pending_pin)));
    CHECK(fsm.pin_matrix.active && fsm.pin_matrix.purpose == CV_PIN_PURPOSE_SETUP_NEW);

    /* Now submit matching PIN "73917391" twice */
    find_pin_positions(&fsm.pin_matrix, "73917391", tap_pos);
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_SETUP_NEW, tap_pos, 8U,
                                   &trng, g_mock_time_ms, NULL, NULL) == CV_VAULT_OK);
    CHECK(fsm.pin_matrix.active && fsm.pin_matrix.purpose == CV_PIN_PURPOSE_SETUP_CONFIRM);

    find_pin_positions(&fsm.pin_matrix, "73917391", tap_pos);
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_SETUP_CONFIRM, tap_pos, 8U,
                                   &trng, g_mock_time_ms, NULL, NULL) == CV_VAULT_OK);

    /* Wallet is now provisioned, unlocked, ready, and ALL onboarding secrets are wiped! */
    CHECK(cv_fsm_is_wallet_ready(&fsm));
    CHECK(fsm.state == CV_STATE_IDLE);
    CHECK(is_all_zero(fsm.onboarding_mnemonic, sizeof(fsm.onboarding_mnemonic)));
    CHECK(is_all_zero(fsm.pending_pin, sizeof(fsm.pending_pin)));
    CHECK(is_all_zero(&fsm.pin_matrix, sizeof(fsm.pin_matrix)));

    /* 4. Lock and unlock via Trezor-style Blind PIN Matrix (preserving ATECC608B protections) */
    cv_fsm_lock_and_wipe_ram(&fsm);
    CHECK(fsm.state == CV_STATE_LOCKED && !cv_fsm_is_wallet_ready(&fsm));

    /* Wrong blind PIN increments counter and triggers backoff */
    CHECK(cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_UNLOCK, &trng));
    find_pin_positions(&fsm.pin_matrix, "00000000", tap_pos);
    uint32_t rem = 0U, backoff = 0U;
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_UNLOCK, tap_pos, 8U,
                                   &trng, g_mock_time_ms, &rem, &backoff) == CV_VAULT_ERR_WRONG_PIN);
    CHECK(rem == CV_PIN_MAX_ATTEMPTS - 1U && backoff > 0U);
    CHECK(fsm.state == CV_STATE_LOCKED && is_all_zero(&fsm.pin_matrix, sizeof(fsm.pin_matrix)));

    /* Advance past backoff, generate fresh blind matrix, unlock with "73917391" */
    g_mock_time_ms += backoff + 1000U;
    CHECK(cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_UNLOCK, &trng));
    find_pin_positions(&fsm.pin_matrix, "73917391", tap_pos);
    CHECK(cv_fsm_pin_matrix_submit(&fsm, CV_PIN_PURPOSE_UNLOCK, tap_pos, 8U,
                                   &trng, g_mock_time_ms, &rem, &backoff) == CV_VAULT_OK);
    CHECK(cv_fsm_is_wallet_ready(&fsm) && fsm.state == CV_STATE_IDLE);
    CHECK(is_all_zero(&fsm.pin_matrix, sizeof(fsm.pin_matrix)));

    cv_fsm_lock_and_wipe_ram(&fsm);
    (void)first_digits;
}

/* =========================================================================
 * 9. Regressions for flaws found in the ESP32 code base
 * ========================================================================= */
static void test_regressions(void)
{
    cv_trng_hal_t trng = { mock_se050_rng, mock_atecc_rng };
    cv_wallet_fsm_t fsm;
    cv_fsm_init(&fsm, NULL);
    fsm.state = CV_STATE_ONBOARDING;

    /* Shamir and Restore silently produced an unrelated new 12-word seed */
    CHECK(!cv_fsm_setup_start(&fsm, CV_SETUP_MODE_SLIP39_2OF3, &trng));
    CHECK(!cv_fsm_setup_start(&fsm, CV_SETUP_MODE_SLIP39_3OF5, &trng));
    CHECK(!cv_fsm_setup_start(&fsm, CV_SETUP_MODE_RESTORE, &trng));
    CHECK(fsm.onboarding_mnemonic[0] == '\0');
    CHECK(cv_fsm_setup_start(&fsm, CV_SETUP_MODE_BIP39_24, &trng));

    /* A dead MCU RNG must stop seed creation */
    uint8_t ent[32];
    g_mock_mcu_rng_fail = true;
    CHECK(cv_generate_conditioned_entropy(&trng, NULL, 0U, ent, sizeof(ent)) == CV_CRYPTO_ERR_TRNG_FAIL);
    CHECK(!cv_fsm_setup_start(&fsm, CV_SETUP_MODE_BIP39_12, &trng));
    g_mock_mcu_rng_fail = false;

    /* The vault must not start without storage */
    cv_vault_hal_t h = { mock_se050_derive, mock_atecc_derive, mock_counter_read, mock_counter_inc,
                         mock_se_wipe, mock_uid, mock_uptime, &trng, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    CHECK(cv_vault_init(&h) == CV_VAULT_ERR_INVALID_ARG);
}

/* =========================================================================
 * 10. Firmware 1.0 audit: each check failed before its fix
 * ========================================================================= */
static uint8_t g_enrolled[32];
static unsigned g_chip_tries;
static int chip_enroll(const uint8_t *k, size_t n) { (void)n; memcpy(g_enrolled, k, 32U); g_chip_tries = 0U; return 0; }
static int chip_derive(const uint8_t *k, size_t n, uint8_t out[32])
{
    if (g_chip_tries >= CV_PIN_MAX_ATTEMPTS || memcmp(k, g_enrolled, 32U) != 0) { g_chip_tries++; return 1; }
    g_chip_tries = 0U;
    return mock_se050_derive(k, n, out);
}
static int wipe_fails(void) { return -1; }

static size_t approve_tx(uint8_t *t, uint8_t first_amount_byte, size_t at)
{
    static const uint8_t head[] = { 0x02, 0xf8, 0x6b, 0x01, 0x80, 0x01, 0x02, 0x82, 0xea, 0x60, 0x94 };
    memcpy(t, head, sizeof(head));
    size_t p = sizeof(head);
    memset(t + p, 0x22, 20U); p += 20U;
    t[p++] = 0x80U; t[p++] = 0xb8U; t[p++] = 68U;
    static const uint8_t sel[4] = { 0x09, 0x5e, 0xa7, 0xb3 };
    memcpy(t + p, sel, 4U);
    memset(t + p + 4U, 0, 64U);
    memset(t + p + 16U, 0x33, 20U);
    t[p + 36U + at] = first_amount_byte;
    p += 68U;
    t[p++] = 0xc0U;
    t[2] = (uint8_t)(p - 3U);
    return p;
}

static int g_chip_dead;
static int chip_ready(void) { return g_chip_dead; }
/* The encrypted seed kept in the secure element, one slot per PIN */
#define SLOTS 24U
static struct { bool used, alive, boxed; uint8_t pin[32], box[128]; } g_slot[SLOTS];
static uint32_t g_cur;
static unsigned g_box_puts;
static int g_box_fail;                         /* 1 write fails, 2 write goes wrong unnoticed, 3 read fails, 4 forget fails */
static int g_save_fail;                        /* 1 nothing saved, 2 saved but reported as failed */
static int slot_enroll(const uint8_t *k, size_t n)
{
    uint32_t i = 1U;
    while (i < SLOTS && g_slot[i].used) { i++; }
    if (i == SLOTS || n != 32U) { return -1; }
    g_slot[i].used = g_slot[i].alive = true;
    memcpy(g_slot[i].pin, k, 32U);
    g_cur = i;
    return 0;
}
static int slot_derive(const uint8_t *k, size_t n, uint8_t out[32])
{
    if (!g_slot[g_cur].alive) { return -1; }
    if (memcmp(k, g_slot[g_cur].pin, 32U) != 0) { return 1; }
    int rc = mock_se050_derive(k, n, out);
    out[0] ^= (uint8_t)g_cur;                  /* every slot holds a secret of its own */
    return rc;
}
static int box_put(const uint8_t *in, size_t n)
{
    if (g_box_fail == 1 || n != 128U || g_slot[g_cur].boxed) { return -1; }
    memcpy(g_slot[g_cur].box, in, n);
    if (g_box_fail == 2) { g_slot[g_cur].box[50] ^= 1U; }
    g_slot[g_cur].boxed = true;
    g_box_puts++;
    return 0;
}
static int box_get(const uint8_t *k, size_t kn, uint8_t *out, size_t n)
{
    if (g_box_fail == 3 || !g_slot[g_cur].boxed || kn != 32U || memcmp(k, g_slot[g_cur].pin, 32U) != 0 || n != 128U) { return -1; }
    memcpy(out, g_slot[g_cur].box, n);
    return 0;
}
static uint32_t slot_now(void) { return g_cur; }
static void slot_select(uint32_t i) { g_cur = i; }
static int slot_forget(uint32_t i) { if (g_box_fail == 4) { return -1; } g_slot[i].alive = g_slot[i].boxed = false; return 0; }
static int slot_wipe(void) { return slot_forget(g_cur); }
static unsigned slots_alive(void) { unsigned n = 0U; for (unsigned i = 0U; i < SLOTS; i++) { n += (g_slot[i].alive || g_slot[i].boxed) ? 1U : 0U; } return n; }
static int slot_save(const void *in, size_t n)
{
    if (g_save_fail == 1) { return -1; }
    int rc = mock_nvs_save(in, n);
    return (g_save_fail == 2) ? -1 : rc;
}
static cv_vault_err_t try_pin(const char *pin, cv_secret_t *out)
{
    uint32_t rem = 0U, wait = 0U;
    g_mock_time_ms += 200000U;
    return cv_vault_unlock(pin, strlen(pin), out, &rem, &wait);
}
static void test_vault_box(void)
{
    static cv_trng_hal_t trng = { mock_se050_rng, mock_atecc_rng };
    static cv_vault_hal_t h = { slot_derive, mock_atecc_derive, mock_counter_read, mock_counter_inc,
                         slot_wipe, mock_uid, mock_uptime, &trng,
                         mock_nvs_load, slot_save, mock_nvs_erase, slot_enroll, chip_ready, NULL, NULL, NULL,
                         box_put, box_get, slot_now, slot_select, slot_forget };
    cv_secret_t secret, out;
    cv_vault_record_t rec;
    uint32_t rem = 0U, wait = 0U;
    randombytes_buf(&secret, sizeof(secret));
    mock_nvs_erase();
    g_mock_time_ms = 9000000U;
    h.se_forget = NULL;
    CHECK(cv_vault_init(&h) == CV_VAULT_ERR_INVALID_ARG);
    h.se_forget = slot_forget; h.se_vault_get = NULL;
    CHECK(cv_vault_init(&h) == CV_VAULT_ERR_INVALID_ARG);
    h.se_vault_get = box_get;
    CHECK(cv_vault_init(&h) == CV_VAULT_OK);
    CHECK(cv_vault_change_pin("83024617", 8U, &secret) == CV_VAULT_ERR_NOT_PROVISIONED);

    /* Whatever goes wrong while it is written, no wallet is recorded */
    for (g_box_fail = 1; g_box_fail <= 3; g_box_fail++) {
        CHECK(cv_vault_provision("83024617", 8U, &secret) == CV_VAULT_ERR_SE_FAIL);
        CHECK(cv_vault_status() == CV_VAULT_ERR_NOT_PROVISIONED);
    }
    g_box_fail = 0; g_box_puts = 0U;
    CHECK(cv_vault_provision("83024617", 8U, &secret) == CV_VAULT_OK && g_box_puts == 1U && slots_alive() == 1U);
    memcpy(&rec, g_mock_nvs_blob, sizeof(rec));
    CHECK(rec.version == CV_VAULT_SCHEMA_IN_SE && rec.se.slot == g_cur && rec.se.stale == 0U && is_all_zero(rec.gcm_tag, sizeof(rec.gcm_tag)) &&
          is_all_zero(rec.ciphertext, sizeof(rec.ciphertext)) && is_all_zero(rec.rest, sizeof(rec.rest)));
    for (int i = 0; i < 20; i++) { CHECK_QUIET(try_pin("83024617", &out) == CV_VAULT_OK && memcmp(&secret, &out, sizeof(out)) == 0); }
    CHECK(g_box_puts == 1U);                                  /* unlocking never writes it */

    /* A chip that fails after it took the right PIN costs no try, however often */
    g_box_fail = 3;
    for (int i = 0; i < 20; i++) { CHECK_QUIET(try_pin("83024617", &out) == CV_VAULT_ERR_SE_FAIL); }
    g_box_fail = 0;
    g_mock_time_ms += 200000U;
    CHECK(cv_vault_unlock("83024618", 8U, &out, &rem, &wait) == CV_VAULT_ERR_WRONG_PIN && rem == 7U);
    CHECK(try_pin("83024617", &out) == CV_VAULT_OK && memcmp(&secret, &out, sizeof(out)) == 0);

    /* A new PIN: only that one opens, and nothing of the old one is left */
    CHECK(cv_vault_change_pin("50917326", 8U, &secret) == CV_VAULT_OK && slots_alive() == 1U);
    CHECK(try_pin("83024617", &out) == CV_VAULT_ERR_WRONG_PIN);
    CHECK(try_pin("50917326", &out) == CV_VAULT_OK && memcmp(&secret, &out, sizeof(out)) == 0);

    /* The new one cannot be stored: the old one stays, and nothing is left behind */
    for (g_box_fail = 1; g_box_fail <= 3; g_box_fail++) {
        CHECK(cv_vault_change_pin("61840275", 8U, &secret) == CV_VAULT_ERR_SE_FAIL);
        int f = g_box_fail; g_box_fail = 0;
        CHECK(slots_alive() == 1U && try_pin("50917326", &out) == CV_VAULT_OK);
        g_box_fail = f;
    }
    g_box_fail = 0; g_save_fail = 1;
    CHECK(cv_vault_change_pin("61840275", 8U, &secret) != CV_VAULT_OK && slots_alive() == 1U);
    g_save_fail = 0;
    CHECK(try_pin("50917326", &out) == CV_VAULT_OK);

    /* Saved, although the storage said it was not: the new PIN counts, and the old slot must not come back */
    g_save_fail = 2;
    CHECK(cv_vault_change_pin("61840275", 8U, &secret) == CV_VAULT_OK && slots_alive() == 1U);
    g_save_fail = 0;
    CHECK(try_pin("61840275", &out) == CV_VAULT_OK && memcmp(&secret, &out, sizeof(out)) == 0);

    /* The old slot could not be erased at once: the next unlock does it, a wipe does too */
    g_box_fail = 4;
    CHECK(cv_vault_change_pin("27059184", 8U, &secret) == CV_VAULT_OK && slots_alive() == 2U);
    CHECK(cv_vault_change_pin("99120473", 8U, &secret) == CV_VAULT_ERR_SE_FAIL && slots_alive() == 2U);   /* no pile of leftovers */
    CHECK(try_pin("27059184", &out) == CV_VAULT_OK);
    g_box_fail = 0;
    CHECK(try_pin("27059184", &out) == CV_VAULT_OK && slots_alive() == 1U);
    g_box_fail = 4;
    CHECK(cv_vault_change_pin("50917326", 8U, &secret) == CV_VAULT_OK && slots_alive() == 2U);
    CHECK(cv_vault_wipe() != CV_VAULT_OK);
    mock_nvs_save(&rec, sizeof(rec));
    g_box_fail = 0;
    memset(g_slot, 0, sizeof(g_slot));
    CHECK(cv_vault_provision("83024617", 8U, &secret) == CV_VAULT_OK);

    /* Another wallet's box, or a changed one, is refused */
    g_slot[g_cur].box[20] ^= 1U;
    CHECK(try_pin("83024617", &out) == CV_VAULT_ERR_AUTH_FAIL && is_all_zero((const uint8_t *)&out, sizeof(out)));
    CHECK(cv_vault_wipe() == CV_VAULT_OK && cv_vault_status() == CV_VAULT_ERR_NOT_PROVISIONED && slots_alive() == 0U);
}
static void test_audit_v1(void)
{
    cv_trng_hal_t trng = { mock_se050_rng, mock_atecc_rng };
    cv_vault_hal_t h = { chip_derive, mock_atecc_derive, mock_counter_read, mock_counter_inc,
                         mock_se_wipe, mock_uid, mock_uptime, &trng,
                         mock_nvs_load, mock_nvs_save, mock_nvs_erase, chip_enroll, chip_ready, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    cv_secret_t seed, out;
    uint32_t rem = 0U, wait = 0U;
    randombytes_buf(&seed, sizeof(seed));
    mock_nvs_erase();
    g_mock_time_ms = 1000000U;
    CHECK(cv_vault_init(&h) == CV_VAULT_OK);
    CHECK(cv_vault_status() == CV_VAULT_ERR_NOT_PROVISIONED);
    CHECK(cv_vault_provision("83028302", 8U, &seed) == CV_VAULT_OK);
    CHECK(cv_vault_unlock("83028302", 8U, &out, &rem, &wait) == CV_VAULT_OK && memcmp(&seed, &out, sizeof(seed)) == 0);

    /* A dead chip is reported and costs nothing, however often the right PIN is entered */
    uint32_t c0 = 0U, c1 = 0U;
    (void)mock_counter_read(&c0);
    g_chip_dead = -1;
    for (int i = 0; i < 20; i++) { CHECK(cv_vault_unlock("83028302", 8U, &out, &rem, &wait) == CV_VAULT_ERR_SE_FAIL); }
    g_chip_dead = 0;
    (void)mock_counter_read(&c1);
    CHECK(c0 == c1);
    CHECK(cv_vault_unlock("83028302", 8U, &out, &rem, &wait) == CV_VAULT_OK);

    /* The chip refusing a PIN is a wrong PIN, not a chip fault */
    CHECK(cv_vault_unlock("83038303", 8U, &out, &rem, &wait) == CV_VAULT_ERR_WRONG_PIN && rem == 7U && wait == 1000U);

    /* Someone who can rewrite flash resets our count; the chip must still stop them */
    cv_vault_record_t good;
    CHECK(cv_vault_wipe() == CV_VAULT_OK);
    CHECK(cv_vault_provision("83028302", 8U, &seed) == CV_VAULT_OK);
    memcpy(&good, g_mock_nvs_blob, sizeof(good));
    for (unsigned i = 0U; i < 8U; i++) {
        g_mock_time_ms += 200000U;
        CHECK(cv_vault_unlock("83038303", 8U, &out, &rem, &wait) == CV_VAULT_ERR_WRONG_PIN);
        good.counter_baseline = g_mock_counter;
        memcpy(g_mock_nvs_blob, &good, sizeof(good));
    }
    g_mock_time_ms += 200000U;
    CHECK(cv_vault_unlock("83028302", 8U, &out, &rem, &wait) == CV_VAULT_ERR_WRONG_PIN);

    /* A damaged record is not an empty device */
    g_mock_nvs_blob[0] ^= 0xFFU;
    CHECK(cv_vault_status() == CV_VAULT_ERR_STORAGE_FAIL);

    /* An erase that did not finish must not be reported as done */
    h.se_wipe_slots = wipe_fails;
    CHECK(cv_vault_init(&h) == CV_VAULT_OK);
    CHECK(cv_vault_provision("83028302", 8U, &seed) == CV_VAULT_OK);
    g_mock_counter += 8U;
    CHECK(cv_vault_unlock("83028302", 8U, &out, &rem, &wait) == CV_VAULT_ERR_WIPE_FAIL);

    /* Approvals one unit short of "everything" need the same warning */
    const cv_coin_adapter_t *eth = cv_coin_find_by_id(CV_COIN_ID_ETH);
    cv_clear_sign_summary_t sum;
    uint8_t tx[160];
    size_t n = approve_tx(tx, 0x7fU, 0U);
    CHECK(eth->parse_tx(tx, n, &sum) == CV_COIN_OK);
    CHECK((sum.warning_flags & CV_WARN_UNLIMITED_APPROVAL) != 0U && strcmp(sum.amount, "UNLIMITED") == 0);
    n = approve_tx(tx, 0x10U, 20U);                     /* 2^92 units: not "everything", and yet far too much */
    CHECK(eth->parse_tx(tx, n, &sum) == CV_COIN_OK && (sum.warning_flags & CV_WARN_UNLIMITED_APPROVAL) != 0U);
    CHECK(strcmp(sum.amount, "4951760157141521099596496896 units") == 0);
    n = approve_tx(tx, 0x0FU, 0U);                      /* the same bytes as a payment: readable, not hex */
    for (size_t i = 0U; i + 4U <= n; i++) { if (memcmp(tx + i, "\x09\x5e\xa7\xb3", 4U) == 0) { memcpy(tx + i, "\xa9\x05\x9c\xbb", 4U); } }
    CHECK(eth->parse_tx(tx, n, &sum) == CV_COIN_OK && strcmp(sum.amount, "HUGE: over 6.78 x 10^75 units") == 0);
    n = approve_tx(tx, 5U, 31U);
    CHECK(eth->parse_tx(tx, n, &sum) == CV_COIN_OK && (sum.warning_flags & CV_WARN_UNLIMITED_APPROVAL) == 0U);

    /* Going back during setup must wipe the words */
    static cv_wallet_fsm_t fsm;
    cv_fsm_init(&fsm, NULL);
    fsm.state = CV_STATE_ONBOARDING;
    CHECK(cv_fsm_setup_start(&fsm, CV_SETUP_MODE_BIP39_24, &trng));
    cv_fsm_setup_abort(&fsm);
    CHECK(fsm.onboarding_mnemonic[0] == '\0');

    /* Every wallet is different: no repeats, and every bit moves */
    enum { N = 2000 };
    static uint8_t ent[N][32];
    unsigned ones[256] = { 0U };
    for (unsigned i = 0U; i < N; i++) {
        CHECK_QUIET(cv_generate_conditioned_entropy(&trng, NULL, 0U, ent[i], 32U) == CV_CRYPTO_OK);
        for (unsigned j = 0U; j < i; j++) { CHECK_QUIET(memcmp(ent[i], ent[j], 32U) != 0); }
        for (unsigned b = 0U; b < 256U; b++) { ones[b] += ((unsigned)ent[i][b / 8U] >> (b % 8U)) & 1U; }
    }
    for (unsigned b = 0U; b < 256U; b++) { CHECK_QUIET(ones[b] > 850U && ones[b] < 1150U); }
    g_passed++;
}

/* =========================================================================
 * 11. Version 1.4: the unlocked secret, older wallets, passphrases
 * ========================================================================= */
static const char ABANDON[] = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

static unsigned g_v14_sigs;
static void v14_sig(uint16_t coin, const uint8_t *sig, size_t n) { (void)coin; (void)sig; if (n == 65U) { g_v14_sigs++; } }
/* rng NULL: the pad was already drawn, as for the repeated PIN */
static cv_vault_err_t give_pin(cv_wallet_fsm_t *fsm, const cv_trng_hal_t *trng, cv_pin_purpose_t what, const char *pin)
{
    static cv_trng_hal_t t = { mock_se050_rng, mock_atecc_rng };
    uint8_t pos[CV_PIN_MATRIX_MAX_DIGITS];
    uint32_t rem = 0U, wait = 0U;
    if (trng != NULL) { CHECK(cv_fsm_pin_matrix_start(fsm, what, trng)); }
    find_pin_positions(&fsm->pin_matrix, pin, pos);
    return cv_fsm_pin_matrix_submit(fsm, what, pos, strlen(pin), &t, g_mock_time_ms, &rem, &wait);
}
static cv_vault_err_t enter_pin(cv_wallet_fsm_t *fsm, cv_trng_hal_t *trng, const char *pin)
{
    uint8_t pos[CV_PIN_MATRIX_MAX_DIGITS];
    uint32_t rem = 0U, wait = 0U;
    CHECK(cv_fsm_pin_matrix_start(fsm, CV_PIN_PURPOSE_UNLOCK, trng));
    find_pin_positions(&fsm->pin_matrix, pin, pos);
    return cv_fsm_pin_matrix_submit(fsm, CV_PIN_PURPOSE_UNLOCK, pos, strlen(pin), trng, g_mock_time_ms, &rem, &wait);
}
static void test_v14(void)
{
    static cv_trng_hal_t trng = { mock_se050_rng, mock_atecc_rng };
    static const cv_vault_hal_t h = { mock_se050_derive, mock_atecc_derive, mock_counter_read, mock_counter_inc,
                         mock_se_wipe, mock_uid, mock_uptime, &trng,
                         mock_nvs_load, mock_nvs_save, mock_nvs_erase, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL };
    CHECK(cv_vault_init(&h) == CV_VAULT_OK);
    g_mock_time_ms = 5000000U;

    /* Sealed secret: opens unchanged, and any changed bit is refused */
    static cv_session_t ss;
    cv_secret_t sec, back;
    memset(&sec, 0, sizeof(sec));
    CHECK(cv_bip39_mnemonic_to_seed(ABANDON, "", sec.seed) == CV_CRYPTO_OK);
    CHECK(cv_session_seal(&ss, &sec) && cv_session_open(&ss, &back) && memcmp(&sec, &back, sizeof(sec)) == 0);
    for (size_t i = 0U; i < sizeof(ss); i++) {
        ((uint8_t *)&ss)[i] ^= 4U;
        CHECK_QUIET(!cv_session_open(&ss, &back) && is_all_zero(&back, sizeof(back)));
        ((uint8_t *)&ss)[i] ^= 4U;
    }
    static cv_session_t first;
    first = ss;
    CHECK(cv_session_seal(&ss, &sec) && memcmp(&first, &ss, sizeof(ss)) != 0 && !cv_session_open(&first, &back));
    cv_session_drop(&ss);
    CHECK(is_all_zero(&ss, sizeof(ss)) && !cv_session_open(&ss, &back));
    g_mock_mcu_rng_fail = true;
    CHECK(!cv_session_seal(&ss, &sec) && is_all_zero(&ss, sizeof(ss)));
    g_mock_mcu_rng_fail = false;

    static cv_wallet_fsm_t fsm;
    cv_fsm_init(&fsm, NULL);
    fsm.state = CV_STATE_LOCKED;
    char pass[51] = "x";
    uint8_t code[4], code2[4];

    /* Entropy round trip for both lengths, nothing for a bad phrase */
    uint8_t ent[32], got[32];
    char words[CV_BIP39_MAX_MNEMONIC_LEN];
    randombytes_buf(ent, sizeof(ent));
    CHECK(cv_bip39_generate_mnemonic(ent, 32U, words, sizeof(words)) == CV_CRYPTO_OK && cv_bip39_entropy(words, got) == 32U && memcmp(ent, got, 32U) == 0);
    CHECK(cv_bip39_generate_mnemonic(ent, 16U, words, sizeof(words)) == CV_CRYPTO_OK && cv_bip39_entropy(words, got) == 16U && memcmp(ent, got, 16U) == 0);
    CHECK(cv_bip39_entropy("abandon abandon abandon", got) == 0U && is_all_zero(got, sizeof(got)));

    /* A new wallet, then the published "TREZOR" test seed behind a passphrase */
    sec.entropy_len = (uint8_t)cv_bip39_entropy(ABANDON, sec.entropy);
    CHECK(cv_vault_provision("83028302", 8U, &sec) == CV_VAULT_OK && g_mock_nvs_len == sizeof(cv_vault_record_t));
    g_mock_time_ms += 200000U;
    CHECK(memcmp(g_seen_se, g_seen_at, 32U) != 0 && !is_all_zero(g_seen_at, 32U));       /* the ATECC608B never gets the PIN key */
    CHECK(enter_pin(&fsm, &trng, "83028302") == CV_VAULT_OK && cv_fsm_can_use_passphrase(&fsm));
    CHECK(memcmp(g_seen_se, g_seen_at, 32U) != 0 && !is_all_zero(g_seen_at, 32U));
    snprintf(pass, sizeof(pass), "TREZOR");
    CHECK(cv_fsm_open_passphrase(&fsm, pass, sizeof(pass), code, g_mock_time_ms) && fsm.hidden && is_all_zero(pass, sizeof(pass)));
    uint8_t want[64];
    CHECK(cv_bip39_mnemonic_to_seed(ABANDON, "TREZOR", want) == CV_CRYPTO_OK && want[0] == 0xc5U && want[1] == 0x52U && want[63] == 0x04U);
    CHECK(cv_session_open(&fsm.session, &back) && memcmp(back.seed, want, 64U) == 0 && back.entropy_len == 0U && is_all_zero(back.entropy, 32U));
    snprintf(pass, sizeof(pass), "TREZOR");
    CHECK(!cv_fsm_open_passphrase(&fsm, pass, sizeof(pass), code2, g_mock_time_ms));       /* not from inside another */
    /* Locking goes back to the normal wallet; the same text gives the same code, another text another */
    cv_fsm_lock_and_wipe_ram(&fsm);
    CHECK(!fsm.hidden && enter_pin(&fsm, &trng, "83028302") == CV_VAULT_OK);
    CHECK(cv_session_open(&fsm.session, &back) && memcmp(back.seed, sec.seed, 64U) == 0);
    snprintf(pass, sizeof(pass), "TREZOR");
    CHECK(cv_fsm_open_passphrase(&fsm, pass, sizeof(pass), code2, g_mock_time_ms) && memcmp(code, code2, 4U) == 0);
    cv_fsm_lock_and_wipe_ram(&fsm);
    CHECK(enter_pin(&fsm, &trng, "83028302") == CV_VAULT_OK);
    snprintf(pass, sizeof(pass), "Trezor");
    CHECK(cv_fsm_open_passphrase(&fsm, pass, sizeof(pass), code2, g_mock_time_ms) && memcmp(code, code2, 4U) != 0);

    /* Changing the PIN: not from a passphrase wallet, not without the current one; a wrong one locks */
    CHECK(!cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_CHANGE_VERIFY, &trng) && !cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_SETUP_NEW, &trng));
    cv_fsm_lock_and_wipe_ram(&fsm);
    CHECK(enter_pin(&fsm, &trng, "83028302") == CV_VAULT_OK);
    CHECK(!cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_SETUP_NEW, &trng));
    g_mock_time_ms += 200000U;
    CHECK(give_pin(&fsm, &trng, CV_PIN_PURPOSE_CHANGE_VERIFY, "83038303") == CV_VAULT_ERR_WRONG_PIN && fsm.state == CV_STATE_LOCKED && !fsm.seed_loaded);
    g_mock_time_ms += 200000U;
    CHECK(enter_pin(&fsm, &trng, "83028302") == CV_VAULT_OK);
    CHECK(give_pin(&fsm, &trng, CV_PIN_PURPOSE_CHANGE_VERIFY, "83028302") == CV_VAULT_OK && fsm.changing_pin);
    cv_fsm_change_pin_cancel(&fsm);
    CHECK(!cv_fsm_pin_matrix_start(&fsm, CV_PIN_PURPOSE_SETUP_NEW, &trng));
    CHECK(give_pin(&fsm, &trng, CV_PIN_PURPOSE_CHANGE_VERIFY, "83028302") == CV_VAULT_OK);
    CHECK(give_pin(&fsm, &trng, CV_PIN_PURPOSE_SETUP_NEW, "50917326") == CV_VAULT_OK);
    CHECK(give_pin(&fsm, NULL, CV_PIN_PURPOSE_SETUP_CONFIRM, "50917327") == CV_VAULT_ERR_WRONG_PIN && fsm.changing_pin);
    CHECK(give_pin(&fsm, &trng, CV_PIN_PURPOSE_SETUP_NEW, "50917326") == CV_VAULT_OK);
    CHECK(give_pin(&fsm, NULL, CV_PIN_PURPOSE_SETUP_CONFIRM, "50917326") == CV_VAULT_OK && !fsm.changing_pin && fsm.pending_pin_len == 0U);
    CHECK(fsm.state == CV_STATE_IDLE && cv_session_open(&fsm.session, &back) && memcmp(back.seed, sec.seed, 64U) == 0);
    cv_fsm_lock_and_wipe_ram(&fsm);
    CHECK(enter_pin(&fsm, &trng, "83028302") == CV_VAULT_ERR_WRONG_PIN);
    g_mock_time_ms += 200000U;
    CHECK(enter_pin(&fsm, &trng, "50917326") == CV_VAULT_OK && cv_session_open(&fsm.session, &back) && memcmp(&back, &sec, sizeof(sec)) == 0);

    /* A payment changed after it was shown is not signed */
    static cv_tx_request_t req;
    memset(&req, 0, sizeof(req));
    req.coin_id = CV_COIN_ID_ETH;
    static const uint32_t path[5] = { 0x8000002CU, 0x8000003CU, 0x80000000U, 0U, 0U };
    memcpy(req.path, path, sizeof(path));
    req.path_len = 5U;
    req.raw_tx_len = approve_tx(req.raw_tx, 5U, 31U);
    for (unsigned change = 0U; change < 2U; change++) {
        g_fsm_err_count = 0; g_v14_sigs = 0U;
        cv_fsm_event_t e;
        memset(&e, 0, sizeof(e));
        static const cv_fsm_callbacks_t cb = { .host_send_signature = v14_sig, .host_send_error = cb_err };
        fsm.cb = &cb;
        e.type = CV_EVT_HOST_TX_REQUEST; e.now_ms = g_mock_time_ms; e.data.tx_req = &req;
        cv_fsm_handle_event(&fsm, &e);
        CHECK(fsm.state == CV_STATE_REVIEW_TX);
        memset(&e, 0, sizeof(e));
        e.type = CV_EVT_BTN_DOWN; e.now_ms = g_mock_time_ms;
        for (unsigned i = 0U; i < 8U; i++) { cv_fsm_handle_event(&fsm, &e); }
        CHECK(fsm.all_fields_viewed);
        if (change != 0U) { fsm.pending_tx.raw_tx[40] ^= 1U; }
        e.type = CV_EVT_BTN_CONFIRM_HOLD; e.data.hold_duration_ms = 2000U;
        cv_fsm_handle_event(&fsm, &e);
        CHECK((g_v14_sigs == 1U) == (change == 0U) && (g_fsm_err_count == 0) == (change == 0U));
    }
    cv_fsm_lock_and_wipe_ram(&fsm);
}

unsigned vectors(const char *file);
int main(void)
{
    CHECK(sodium_init() >= 0);
    test_crypto_vectors();
    test_coins_and_signing();
    test_pin_vault();
    test_wire_and_atecc();
    test_fsm_invariants();
    test_trezor_bip39_passphrase_and_slip39();
    test_trezor_ui_flow();
    test_interactive_setup_and_blind_pin();
    test_regressions();
    test_audit_v1();
    test_vault_box();
    test_v14();
    unsigned n = vectors("tests/vectors.txt");
    CHECK(n > 10U);
    printf("%u payments match the networks' own software\n", n);
    printf("ALL AZAEL SECURITY & CRYPTO TESTS PASSED (%d assertions)\n", g_passed);
    return 0;
}
