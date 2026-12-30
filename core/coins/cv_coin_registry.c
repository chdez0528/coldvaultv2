/**
 * @file cv_coin_registry.c
 * @brief Hardened multi-coin adapter registry, strict clear-signing parsers,
 *        and audited-library address derivation & signing for:
 *          - Bitcoin (SegWit BIP-84 / Taproot BIP-86 via libsecp256k1)
 *          - Ethereum (EIP-1559 + ERC-20 via libsecp256k1 + Keccak-256)
 *          - Solana (Ed25519 SLIP-0010 via libsodium)
 */

#include "cv_coin_registry.h"

#include <stdio.h>
#include <string.h>

#include "mbedtls/ripemd160.h"
#include "mbedtls/sha256.h"

#if defined(CV_USE_SECP256K1)
#include <secp256k1.h>
#include <secp256k1_extrakeys.h>
#include <secp256k1_recovery.h>
#include <secp256k1_schnorrsig.h>
#endif

#if defined(CV_USE_LIBSODIUM)
#include <sodium.h>
#endif

static const cv_coin_adapter_t *g_adapters[CV_COIN_MAX_ADAPTERS];
static size_t g_adapter_count = 0U;

/* =========================================================================
 * Bounded Formatting & Encoding Utilities (zero heap allocations)
 * ========================================================================= */
static void bytes_to_hex(const uint8_t *in, size_t len, char *out, size_t out_max)
{
    static const char hex[] = "0123456789abcdef";
    size_t pos = 0U;
    for (size_t i = 0; i < len && (pos + 2U) < out_max; i++) {
        out[pos++] = hex[(in[i] >> 4) & 0x0FU];
        out[pos++] = hex[in[i] & 0x0FU];
    }
    if (out_max > 0U) {
        out[pos] = '\0';
    }
}

/**
 * @brief Format a 20-byte Ethereum address with EIP-55 mixed-case checksum.
 */
static void eth_format_eip55(const uint8_t addr20[20], char *out, size_t out_max)
{
    if (out_max < 43U) {
        if (out_max > 0U) {
            out[0] = '\0';
        }
        return;
    }
    char lower[41];
    bytes_to_hex(addr20, 20U, lower, sizeof(lower));

    uint8_t hash[32];
    cv_keccak256((const uint8_t *)lower, 40U, hash);

    out[0] = '0';
    out[1] = 'x';
    for (size_t i = 0U; i < 40U; i++) {
        char c = lower[i];
        uint8_t nibble = (i % 2U == 0U) ? (uint8_t)((hash[i / 2U] >> 4) & 0x0FU)
                                        : (uint8_t)(hash[i / 2U] & 0x0FU);
        if (c >= 'a' && c <= 'f' && nibble >= 8U) {
            c = (char)(c - ('a' - 'A'));
        }
        out[2U + i] = c;
    }
    out[42] = '\0';
}

/**
 * @brief Bounded Base58 encoder for 32-byte Solana public keys.
 */
static bool base58_encode_32(const uint8_t in[32], char *out, size_t out_max)
{
    static const char ALPHABET[] =
        "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    if (out == NULL || out_max < 45U) {
        return false;
    }

    size_t zeros = 0U;
    while (zeros < 32U && in[zeros] == 0U) {
        zeros++;
    }

    uint8_t buf[48];
    memset(buf, 0, sizeof(buf));
    size_t length = 0U;

    for (size_t i = zeros; i < 32U; i++) {
        uint32_t carry = in[i];
        size_t j = 0U;
        for (size_t k = sizeof(buf); k > 0U && (carry != 0U || j < length); k--, j++) {
            size_t idx = k - 1U;
            carry += 256U * (uint32_t)buf[idx];
            buf[idx] = (uint8_t)(carry % 58U);
            carry /= 58U;
        }
        length = j;
    }

    size_t start = sizeof(buf) - length;
    while (start < sizeof(buf) && buf[start] == 0U) {
        start++;
    }

    size_t out_len = zeros + (sizeof(buf) - start);
    if (out_len + 1U > out_max) {
        return false;
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < zeros; i++) {
        out[pos++] = '1';
    }
    for (size_t i = start; i < sizeof(buf); i++) {
        out[pos++] = ALPHABET[buf[i]];
    }
    out[pos] = '\0';
    return true;
}

/* Bech32 / Bech32m (BIP-173 / BIP-350) witness address encoder */
static uint32_t bech32_polymod_step(uint32_t pre)
{
    uint32_t b = pre >> 25;
    return ((pre & 0x1FFFFFFU) << 5) ^
           (((b >> 0) & 1U) ? 0x3b6a57b2U : 0U) ^
           (((b >> 1) & 1U) ? 0x26508e6dU : 0U) ^
           (((b >> 2) & 1U) ? 0x1ea119faU : 0U) ^
           (((b >> 3) & 1U) ? 0x3d4233ddU : 0U) ^
           (((b >> 4) & 1U) ? 0x2a1462b3U : 0U);
}

static bool segwit_addr_encode(
    const char *hrp,
    uint8_t witver,
    const uint8_t *witprog,
    size_t witprog_len,
    char *out,
    size_t out_max)
{
    static const char CHARSET[] = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    if (hrp == NULL || witprog == NULL || out == NULL ||
        witver > 16U || (witprog_len != 20U && witprog_len != 32U)) {
        return false;
    }

    size_t hrp_len = strlen(hrp);
    uint8_t data[65];
    size_t data_len = 0U;
    data[data_len++] = witver;

    uint32_t acc = 0U;
    unsigned int bits = 0U;
    for (size_t i = 0U; i < witprog_len; i++) {
        acc = (acc << 8) | witprog[i];
        bits += 8U;
        while (bits >= 5U) {
            bits -= 5U;
            data[data_len++] = (uint8_t)((acc >> bits) & 0x1FU);
        }
    }
    if (bits > 0U) {
        data[data_len++] = (uint8_t)((acc << (5U - bits)) & 0x1FU);
    }

    if (hrp_len + 1U + data_len + 6U + 1U > out_max) {
        return false;
    }

    uint32_t chk = 1U;
    for (size_t i = 0U; i < hrp_len; i++) {
        chk = bech32_polymod_step(chk) ^ ((uint32_t)hrp[i] >> 5);
    }
    chk = bech32_polymod_step(chk);
    for (size_t i = 0U; i < hrp_len; i++) {
        chk = bech32_polymod_step(chk) ^ ((uint32_t)hrp[i] & 0x1FU);
    }

    size_t pos = 0U;
    for (size_t i = 0U; i < hrp_len; i++) {
        out[pos++] = hrp[i];
    }
    out[pos++] = '1';
    for (size_t i = 0U; i < data_len; i++) {
        chk = bech32_polymod_step(chk) ^ data[i];
        out[pos++] = CHARSET[data[i]];
    }
    for (size_t i = 0U; i < 6U; i++) {
        chk = bech32_polymod_step(chk);
    }
    uint32_t spec_const = (witver == 0U) ? 1U : 0x2bc830a3U; /* Bech32 vs Bech32m */
    chk ^= spec_const;
    for (size_t i = 0U; i < 6U; i++) {
        out[pos++] = CHARSET[(chk >> ((5U - i) * 5U)) & 0x1FU];
    }
    out[pos] = '\0';
    return true;
}

static uint64_t read_u64_le(const uint8_t *p)
{
    return ((uint64_t)p[0])       | ((uint64_t)p[1] << 8)  |
           ((uint64_t)p[2] << 16) | ((uint64_t)p[3] << 24) |
           ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
           ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
}

static uint64_t read_u64_be(const uint8_t *p, size_t len)
{
    uint64_t v = 0U;
    for (size_t i = 0; i < len && i < 8U; i++) {
        v = (v << 8) | (uint64_t)p[i];
    }
    return v;
}

/**
 * @brief Compare two canonical big-endian unsigned integers (up to 32 bytes).
 *        Returns >0 if a > b, <0 if a < b, 0 if equal.
 */
static int cmp_be_uint(const uint8_t *a, size_t alen, const uint8_t *b, size_t blen)
{
    if (alen != blen) {
        return (alen > blen) ? 1 : -1;
    }
    if (alen == 0U) {
        return 0;
    }
    return memcmp(a, b, alen);
}

/**
 * @brief Format an arbitrary big-endian uint256 (0..32 bytes) to exact decimal.
 *        Returns true if it fit in out_max, false if truncated.
 */
static bool format_u256_be_dec(const uint8_t *be, size_t len, char *out, size_t out_max)
{
    if (out == NULL || out_max < 2U || len > 32U) {
        return false;
    }
    /* Skip leading zeros */
    while (len > 0U && *be == 0U) {
        be++;
        len--;
    }
    if (len == 0U) {
        out[0] = '0';
        out[1] = '\0';
        return true;
    }

    uint8_t tmp[32];
    memcpy(tmp, be, len);
    char rev[80];
    size_t rlen = 0U;

    while (len > 0U) {
        uint32_t rem = 0U;
        size_t new_len = 0U;
        for (size_t i = 0U; i < len; i++) {
            uint32_t cur = (rem << 8) | tmp[i];
            uint8_t q = (uint8_t)(cur / 10U);
            rem = cur % 10U;
            if (new_len > 0U || q != 0U) {
                tmp[new_len++] = q;
            }
        }
        if (rlen >= sizeof(rev)) {
            return false;
        }
        rev[rlen++] = (char)('0' + rem);
        len = new_len;
    }

    if (rlen + 1U > out_max) {
        return false;
    }
    for (size_t i = 0U; i < rlen; i++) {
        out[i] = rev[rlen - 1U - i];
    }
    out[rlen] = '\0';
    return true;
}

/**
 * @brief Format a big-endian wei amount (0..32 bytes) cleanly into out without
 *        ever dropping high-order bytes (> UINT64_MAX).
 */
static void format_eth_wei_u256(const uint8_t *be, size_t len, char *out, size_t out_max)
{
    char dec[80];
    if (!format_u256_be_dec(be, len, dec, sizeof(dec))) {
        snprintf(out, out_max, "OVERFLOW ETH");
        return;
    }
    size_t dlen = strlen(dec);
    if (dlen <= 18U) {
        /* < 1 ETH: display exact "0.<padded> ETH" (trimmed to 8 significant frac digits) */
        char frac[19];
        size_t pad = 18U - dlen;
        memset(frac, '0', pad);
        memcpy(frac + pad, dec, dlen);
        frac[18] = '\0';
        size_t end = 18U;
        while (end > 1U && frac[end - 1U] == '0') {
            end--;
        }
        frac[end] = '\0';
        snprintf(out, out_max, "0.%s ETH", frac);
    } else {
        /* >= 1 ETH: split integer and fractional ETH (up to 6 frac digits) */
        size_t int_len = dlen - 18U;
        if (int_len < 32U && int_len + 25U < out_max) {
            char int_part[32];
            memcpy(int_part, dec, int_len);
            int_part[int_len] = '\0';
            char frac[19];
            memcpy(frac, dec + int_len, 18U);
            frac[18] = '\0';
            size_t end = 18U;
            while (end > 1U && frac[end - 1U] == '0') { end--; }
            frac[end] = '\0';
            snprintf(out, out_max, "%s.%s ETH", int_part, frac);
        } else {
            snprintf(out, out_max, ">10^30 ETH");
        }
    }
}

/* =========================================================================
 * 1. BITCOIN ADAPTER (SegWit BIP-84 & Taproot BIP-86)
 * =========================================================================
 * Strict unsigned BTC clear-signing envelope:
 *   [0]            version/flags (0x84 = BIP-84 SegWit, 0x86 = BIP-86 Taproot)
 *   [1..8]         amount_sats (uint64 LE)
 *   [9..16]        fee_sats (uint64 LE)
 *   [17]           recipient_len (ASCII Bech32/Bech32m address, 14..90)
 *   [18..18+L-1]   recipient_addr (strict lowercase Bech32/Bech32m ASCII)
 *   [18+L..18+L+31] 32-byte BIP-143 / BIP-341 sighash digest (exact length)
 */
/*
 * DISABLED ON PURPOSE. The envelope above carries a host-supplied sighash, so the
 * amount and address on the display are not bound to what gets signed: a hostile
 * host can show 0.00001 BTC and obtain a signature that empties the wallet.
 * Re-enable only once the device parses the full transaction (PSBT), verifies
 * input amounts and change, and computes the BIP-143/BIP-341 sighash itself.
 */
static cv_coin_err_t btc_parse_tx(
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    cv_clear_sign_summary_t *summary)
{
    (void)raw_tx;
    (void)raw_tx_len;
    if (summary == NULL) {
        return CV_COIN_ERR_INVALID_ARG;
    }
    memset(summary, 0, sizeof(*summary));
    snprintf(summary->network, sizeof(summary->network), "Bitcoin (receive only)");
    summary->warning_flags = CV_WARN_BLIND_SIGN_BLOCKED;
    return CV_COIN_ERR_BLIND_SIGN_REFUSED;
}

#if defined(CV_USE_SECP256K1)
static bool btc_taproot_tweak_hash(const uint8_t xonly32[32], uint8_t tweak_out[32])
{
    static const uint8_t TAG[] = "TapTweak";
    uint8_t tag_hash[32];
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);

    bool ok = (mbedtls_sha256(TAG, sizeof(TAG) - 1U, tag_hash, 0) == 0) &&
              (mbedtls_sha256_starts(&ctx, 0) == 0) &&
              (mbedtls_sha256_update(&ctx, tag_hash, 32U) == 0) &&
              (mbedtls_sha256_update(&ctx, tag_hash, 32U) == 0) &&
              (mbedtls_sha256_update(&ctx, xonly32, 32U) == 0) &&
              (mbedtls_sha256_finish(&ctx, tweak_out) == 0);
    mbedtls_sha256_free(&ctx);
    return ok;
}
#endif

static cv_coin_err_t btc_derive_address(
    const cv_hd_key_t *hd_key,
    uint32_t address_type,
    char *addr_out,
    size_t addr_max_len)
{
    if (hd_key == NULL || addr_out == NULL || addr_max_len < 64U) {
        return CV_COIN_ERR_INVALID_ARG;
    }
#if defined(CV_USE_SECP256K1)
    secp256k1_context *ctx = cv_secp256k1_context();
    if (ctx == NULL) {
        return CV_COIN_ERR_SIGN_FAIL;
    }

    cv_coin_err_t ret = CV_COIN_ERR_SIGN_FAIL;
    if (address_type == 86U) {
        /* BIP-86 Taproot: P = internal_key + H_TapTweak(xonly(internal_key))*G */
        secp256k1_keypair kp;
        secp256k1_xonly_pubkey xonly;
        uint8_t xbytes[32];
        uint8_t tweak[32];
        secp256k1_pubkey tweaked_pub;
        secp256k1_xonly_pubkey out_xonly;
        uint8_t out_xbytes[32];

        if (secp256k1_keypair_create(ctx, &kp, hd_key->privkey) == 1 &&
            secp256k1_keypair_xonly_pub(ctx, &xonly, NULL, &kp) == 1 &&
            secp256k1_xonly_pubkey_serialize(ctx, xbytes, &xonly) == 1 &&
            btc_taproot_tweak_hash(xbytes, tweak) &&
            secp256k1_xonly_pubkey_tweak_add(ctx, &tweaked_pub, &xonly, tweak) == 1 &&
            secp256k1_xonly_pubkey_from_pubkey(ctx, &out_xonly, NULL, &tweaked_pub) == 1 &&
            secp256k1_xonly_pubkey_serialize(ctx, out_xbytes, &out_xonly) == 1 &&
            segwit_addr_encode("bc", 1U, out_xbytes, 32U, addr_out, addr_max_len)) {
            ret = CV_COIN_OK;
        }
        cv_secure_zeroize(&kp, sizeof(kp));
        cv_secure_zeroize(tweak, sizeof(tweak));
    } else {
        /* BIP-84 Native SegWit P2WPKH: bc1q + HASH160(compressed_pubkey) */
        secp256k1_pubkey pub;
        uint8_t comp[33];
        size_t comp_len = sizeof(comp);
        uint8_t sha[32];
        uint8_t h160[20];

        if (secp256k1_ec_pubkey_create(ctx, &pub, hd_key->privkey) == 1 &&
            secp256k1_ec_pubkey_serialize(ctx, comp, &comp_len, &pub,
                                          SECP256K1_EC_COMPRESSED) == 1 &&
            mbedtls_sha256(comp, 33U, sha, 0) == 0 &&
            mbedtls_ripemd160(sha, 32U, h160) == 0 &&
            segwit_addr_encode("bc", 0U, h160, 20U, addr_out, addr_max_len)) {
            ret = CV_COIN_OK;
        }
    }
    secp256k1_context_destroy(ctx);
    return ret;
#else
    (void)address_type;
    return CV_COIN_ERR_SIGN_FAIL;
#endif
}

static cv_coin_err_t btc_sign_tx(
    const cv_hd_key_t *hd_key,
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    uint8_t *sig_out,
    size_t *sig_len_io)
{
    (void)hd_key;
    (void)raw_tx;
    (void)raw_tx_len;
    (void)sig_out;
    (void)sig_len_io;
    return CV_COIN_ERR_BLIND_SIGN_REFUSED; /* see btc_parse_tx */
}

static const cv_coin_adapter_t g_btc_adapter = {
    .coin_id = CV_COIN_ID_BTC,
    .slip44_coin_type = 0U,
    .curve = CV_CURVE_SECP256K1,
    .symbol = "BTC",
    .name = "Bitcoin",
    .parse_tx = btc_parse_tx,
    .derive_address = btc_derive_address,
    .sign_tx = btc_sign_tx
};

/* =========================================================================
 * 2. ETHEREUM ADAPTER (EIP-1559 Type-2 + ERC-20 Clear-Signing)
 * =========================================================================
 * Strict canonical RLP reader for EIP-1559:
 *   0x02 || rlp([chain_id, nonce, max_priority_fee, max_fee, gas_limit,
 *                to(20B), value, data, access_list])
 */
static bool rlp_next_item(const uint8_t *buf, size_t len, size_t *offset,
                          const uint8_t **item_ptr, size_t *item_len, bool *is_list)
{
    if (*offset >= len) {
        return false;
    }
    size_t rem = len - *offset;
    uint8_t prefix = buf[*offset];

    if (prefix <= 0x7FU) {
        *is_list = false;
        *item_ptr = buf + *offset;
        *item_len = 1U;
        *offset += 1U;
        return true;
    }
    if (prefix <= 0xB7U) {
        size_t slen = (size_t)(prefix - 0x80U);
        if (rem - 1U < slen) {
            return false;
        }
        /* Canonical RLP: single byte <= 0x7F MUST NOT use 0x81 prefix */
        if (slen == 1U && buf[*offset + 1U] <= 0x7FU) {
            return false;
        }
        *is_list = false;
        *item_ptr = buf + *offset + 1U;
        *item_len = slen;
        *offset += 1U + slen;
        return true;
    }
    if (prefix <= 0xBFU) {
        size_t llen = (size_t)(prefix - 0xB7U);
        if (llen > 4U || rem - 1U < llen) {
            return false;
        }
        /* Canonical RLP: length encoding MUST NOT have leading zero byte */
        if (buf[*offset + 1U] == 0x00U) {
            return false;
        }
        uint64_t slen64 = read_u64_be(buf + *offset + 1U, llen);
        /* Canonical RLP: long-form string MUST have length >= 56 */
        if (slen64 < 56ULL || slen64 > (uint64_t)(rem - 1U - llen)) {
            return false;
        }
        size_t slen = (size_t)slen64;
        *is_list = false;
        *item_ptr = buf + *offset + 1U + llen;
        *item_len = slen;
        *offset += 1U + llen + slen;
        return true;
    }
    if (prefix <= 0xF7U) {
        size_t slen = (size_t)(prefix - 0xC0U);
        if (rem - 1U < slen) {
            return false;
        }
        *is_list = true;
        *item_ptr = buf + *offset + 1U;
        *item_len = slen;
        *offset += 1U + slen;
        return true;
    }

    size_t llen = (size_t)(prefix - 0xF7U);
    if (llen > 4U || rem - 1U < llen) {
        return false;
    }
    if (buf[*offset + 1U] == 0x00U) {
        return false;
    }
    uint64_t slen64 = read_u64_be(buf + *offset + 1U, llen);
    if (slen64 < 56ULL || slen64 > (uint64_t)(rem - 1U - llen)) {
        return false;
    }
    size_t slen = (size_t)slen64;
    *is_list = true;
    *item_ptr = buf + *offset + 1U + llen;
    *item_len = slen;
    *offset += 1U + llen + slen;
    return true;
}

static bool rlp_is_canonical_uint(const uint8_t *p, size_t len, size_t max_bytes)
{
    if (len > max_bytes) {
        return false;
    }
    if (len > 0U && p[0] == 0x00U) {
        return false;
    }
    return true;
}

/**
 * @brief Validate EIP-2930 / EIP-1559 access_list structure:
 *        [[address(20B), [storage_key(32B), ...]], ...]
 */
static bool validate_eth_access_list(const uint8_t *al_buf, size_t al_len)
{
    size_t off = 0U;
    while (off < al_len) {
        const uint8_t *tuple_buf = NULL;
        size_t tuple_len = 0U;
        bool is_list = false;
        if (!rlp_next_item(al_buf, al_len, &off, &tuple_buf, &tuple_len, &is_list) || !is_list) {
            return false;
        }
        size_t toff = 0U;
        const uint8_t *addr_ptr = NULL;
        size_t addr_len = 0U;
        bool addr_list = false;
        if (!rlp_next_item(tuple_buf, tuple_len, &toff, &addr_ptr, &addr_len, &addr_list) ||
            addr_list || addr_len != 20U) {
            return false;
        }
        const uint8_t *keys_buf = NULL;
        size_t keys_len = 0U;
        bool keys_list = false;
        if (!rlp_next_item(tuple_buf, tuple_len, &toff, &keys_buf, &keys_len, &keys_list) ||
            !keys_list || toff != tuple_len) {
            return false;
        }
        size_t koff = 0U;
        while (koff < keys_len) {
            const uint8_t *kptr = NULL;
            size_t klen = 0U;
            bool klist = false;
            if (!rlp_next_item(keys_buf, keys_len, &koff, &kptr, &klen, &klist) ||
                klist || klen != 32U) {
                return false;
            }
        }
    }
    return true;
}

/* Tokens whose decimals the device knows itself. Anything else shows raw units. */
typedef struct { uint64_t chain; const char *address; const char *symbol; unsigned decimals; } cv_token_t;
static const cv_token_t g_tokens[] = {
    { 1ULL,        "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", "USDC", 6U },
    { 1ULL,        "0xdAC17F958D2ee523a2206206994597C13D831ec7", "USDT", 6U },
    { 11155111ULL, "0x1c7D4B196Cb0C7B01d743Fbc6116a902379C7238", "USDC (test)", 6U },
};
static const cv_token_t *find_token(uint64_t chain, const char *eip55)
{
    for (size_t i = 0U; i < sizeof(g_tokens) / sizeof(g_tokens[0]); i++) {
        if (g_tokens[i].chain == chain && strcmp(g_tokens[i].address, eip55) == 0) {
            return &g_tokens[i];
        }
    }
    return NULL;
}
static bool format_token(const char *dec, const cv_token_t *t, char *out, size_t max)
{
    size_t n = strlen(dec), d = t->decimals;
    char padded[96];
    if (n + d + 2U > sizeof(padded)) { return false; }
    size_t zeros = (n <= d) ? (d + 1U - n) : 0U;
    memset(padded, '0', zeros);
    memcpy(padded + zeros, dec, n + 1U);
    n += zeros;
    int w = snprintf(out, max, "%.*s.%s %s", (int)(n - d), padded, padded + n - d, t->symbol);
    return w > 0 && (size_t)w < max;
}

static cv_coin_err_t eth_parse_tx(
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    cv_clear_sign_summary_t *summary)
{
    if (raw_tx == NULL || summary == NULL || raw_tx_len < 4U) {
        return CV_COIN_ERR_PARSE_FAIL;
    }
    memset(summary, 0, sizeof(*summary));

    /* Require EIP-1559 Type-2 envelope (0x02) */
    if (raw_tx[0] != 0x02U) {
        summary->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED;
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    size_t outer_off = 1U;
    const uint8_t *list_buf = NULL;
    size_t list_len = 0U;
    bool is_list = false;
    if (!rlp_next_item(raw_tx, raw_tx_len, &outer_off, &list_buf, &list_len, &is_list) ||
        !is_list || outer_off != raw_tx_len) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    const uint8_t *fields[8];
    size_t flens[8];
    size_t off = 0U;
    for (int i = 0; i < 8; i++) {
        bool flist = false;
        if (!rlp_next_item(list_buf, list_len, &off, &fields[i], &flens[i], &flist) || flist) {
            return CV_COIN_ERR_PARSE_FAIL;
        }
    }

    /* 9th field: access_list (must be a valid RLP list and consume exact list_len) */
    const uint8_t *al_buf = NULL;
    size_t al_len = 0U;
    bool al_is_list = false;
    if (!rlp_next_item(list_buf, list_len, &off, &al_buf, &al_len, &al_is_list) ||
        !al_is_list || off != list_len || !validate_eth_access_list(al_buf, al_len)) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    /* Validate canonical uint encodings on numeric fields */
    if (!rlp_is_canonical_uint(fields[0], flens[0], 8U)  || /* chain_id */
        !rlp_is_canonical_uint(fields[1], flens[1], 8U)  || /* nonce */
        !rlp_is_canonical_uint(fields[2], flens[2], 32U) || /* max_priority_fee */
        !rlp_is_canonical_uint(fields[3], flens[3], 32U) || /* max_fee */
        !rlp_is_canonical_uint(fields[4], flens[4], 8U)  || /* gas_limit */
        !rlp_is_canonical_uint(fields[6], flens[6], 32U)) { /* value (uint256) */
        return CV_COIN_ERR_PARSE_FAIL;
    }

    /* EIP-1559 invariant: max_priority_fee_per_gas <= max_fee_per_gas */
    if (cmp_be_uint(fields[2], flens[2], fields[3], flens[3]) > 0) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    uint64_t chain_id  = read_u64_be(fields[0], flens[0]);
    uint64_t gas_limit = read_u64_be(fields[4], flens[4]);
    const uint8_t *to  = fields[5];
    size_t to_len      = flens[5];
    const uint8_t *data = fields[7];
    size_t data_len     = flens[7];

    if (chain_id == 0ULL || gas_limit == 0ULL) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    if (to_len != 20U) {
        /* Contract creation or invalid recipient: refuse blind signing */
        summary->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED;
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    snprintf(summary->network, sizeof(summary->network),
             (chain_id == 1ULL) ? "Ethereum Mainnet" : "EVM Chain %llu",
             (unsigned long long)chain_id);

    /* Overflow-safe max fee computation (flag CV_WARN_HIGH_FEE if > 0.1 ETH) */
    if (flens[3] > 8U) {
        summary->warning_flags |= CV_WARN_HIGH_FEE;
        snprintf(summary->fee, sizeof(summary->fee), "HIGH FEE (>2^64 wei)");
    } else {
        uint64_t max_fee = read_u64_be(fields[3], flens[3]);
        if (max_fee > 0ULL && gas_limit > (UINT64_MAX / max_fee)) {
            summary->warning_flags |= CV_WARN_HIGH_FEE;
            snprintf(summary->fee, sizeof(summary->fee), "HIGH FEE (overflow)");
        } else {
            uint64_t total_fee_wei = max_fee * gas_limit;
            if (total_fee_wei > 100000000000000000ULL) { /* > 0.1 ETH */
                summary->warning_flags |= CV_WARN_HIGH_FEE;
            }
            uint8_t fee_be[8];
            for (unsigned i = 0U; i < 8U; i++) {
                fee_be[i] = (uint8_t)(total_fee_wei >> (56U - (8U * i)));
            }
            char eth[40];
            format_eth_wei_u256(fee_be, sizeof(fee_be), eth, sizeof(eth));
            snprintf(summary->fee, sizeof(summary->fee), "Max %s", eth);
        }
    }

    /* Check ERC-20 transfer(address,uint256) [0xa9059cbb] or approve [0x095ea7b3] */
    static const uint8_t SEL_TRANSFER[4] = { 0xa9U, 0x05U, 0x9cU, 0xbbU };
    static const uint8_t SEL_APPROVE[4]  = { 0x09U, 0x5eU, 0xa7U, 0xb3U };

    if (data_len == 0U) {
        snprintf(summary->token_symbol, sizeof(summary->token_symbol), "ETH");
        eth_format_eip55(to, summary->recipient, sizeof(summary->recipient));
        format_eth_wei_u256(fields[6], flens[6], summary->amount, sizeof(summary->amount));
    } else if (data_len == 68U &&
               (memcmp(data, SEL_TRANSFER, 4U) == 0 || memcmp(data, SEL_APPROVE, 4U) == 0)) {
        /* Refuse hidden ETH value attached to an ERC-20 call */
        if (flens[6] != 0U) {
            summary->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED;
            return CV_COIN_ERR_BLIND_SIGN_REFUSED;
        }
        /* Strict ABI address padding: bytes 4..15 MUST be zero */
        uint8_t pad_or = 0U;
        for (size_t i = 4U; i < 16U; i++) {
            pad_or |= data[i];
        }
        if (pad_or != 0U) {
            summary->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED;
            return CV_COIN_ERR_PARSE_FAIL;
        }

        bool is_approve = (memcmp(data, SEL_APPROVE, 4U) == 0);
        snprintf(summary->token_symbol, sizeof(summary->token_symbol),
                 is_approve ? "APPROVE" : "ERC-20");
        eth_format_eip55(data + 16U, summary->recipient, sizeof(summary->recipient));

        char contract_eip55[44];
        eth_format_eip55(to, contract_eip55, sizeof(contract_eip55));
        snprintf(summary->extra_lines[0], sizeof(summary->extra_lines[0]),
                 "Token: %s", contract_eip55);
        summary->extra_line_count = 1U;

        /* No token has 2^96 units to spend: anything that large is "unlimited". */
        bool huge = false;
        for (size_t i = 36U; i < 56U; i++) {
            if (data[i] != 0U) {
                huge = true;
                break;
            }
        }
        if (is_approve && huge) {
            summary->warning_flags |= CV_WARN_UNLIMITED_APPROVAL;
            snprintf(summary->amount, sizeof(summary->amount), "UNLIMITED");
        } else {
            /* Format full 256-bit ERC-20 amount without truncating high bytes */
            char dec[80];
            const cv_token_t *tok = find_token(chain_id, contract_eip55);
            bool dec_ok = format_u256_be_dec(data + 36U, 32U, dec, sizeof(dec));
            if (dec_ok && tok != NULL &&
                format_token(dec, tok, summary->amount, sizeof(summary->amount))) {
                /* exact amount in whole tokens */
            } else if (dec_ok &&
                strlen(dec) + 12U < sizeof(summary->amount)) {
                snprintf(summary->amount, sizeof(summary->amount), "%.36s units", dec);
            } else {
                /* > 35 decimal digits: show unambiguous hex prefix + bitwidth */
                char hex_hi[17];
                bytes_to_hex(data + 36U, 8U, hex_hi, sizeof(hex_hi));
                snprintf(summary->amount, sizeof(summary->amount), "0x%s.. (u256)", hex_hi);
            }
        }
    } else {
        /* Unknown calldata: refuse blind signing by default */
        summary->warning_flags |= (CV_WARN_UNKNOWN_CONTRACT | CV_WARN_BLIND_SIGN_BLOCKED);
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    return CV_COIN_OK;
}

static cv_coin_err_t eth_derive_address(
    const cv_hd_key_t *hd_key,
    uint32_t address_type,
    char *addr_out,
    size_t addr_max_len)
{
    (void)address_type;
    if (hd_key == NULL || addr_out == NULL || addr_max_len < 43U) {
        return CV_COIN_ERR_INVALID_ARG;
    }
#if defined(CV_USE_SECP256K1)
    secp256k1_context *ctx = cv_secp256k1_context();
    if (ctx == NULL) {
        return CV_COIN_ERR_SIGN_FAIL;
    }
    secp256k1_pubkey pub;
    uint8_t uncomp[65];
    size_t uncomp_len = sizeof(uncomp);
    uint8_t hash[32];
    cv_coin_err_t ret = CV_COIN_ERR_SIGN_FAIL;

    if (secp256k1_ec_pubkey_create(ctx, &pub, hd_key->privkey) == 1 &&
        secp256k1_ec_pubkey_serialize(ctx, uncomp, &uncomp_len, &pub,
                                      SECP256K1_EC_UNCOMPRESSED) == 1 &&
        uncomp_len == 65U) {
        cv_keccak256(uncomp + 1U, 64U, hash);
        eth_format_eip55(hash + 12U, addr_out, addr_max_len);
        ret = CV_COIN_OK;
    }
    secp256k1_context_destroy(ctx);
    return ret;
#else
    return CV_COIN_ERR_SIGN_FAIL;
#endif
}

static cv_coin_err_t eth_sign_tx(
    const cv_hd_key_t *hd_key,
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    uint8_t *sig_out,
    size_t *sig_len_io)
{
    if (hd_key == NULL || raw_tx == NULL || sig_out == NULL ||
        sig_len_io == NULL || *sig_len_io < 65U) {
        return CV_COIN_ERR_INVALID_ARG;
    }

    cv_clear_sign_summary_t check_summary;
    if (eth_parse_tx(raw_tx, raw_tx_len, &check_summary) != CV_COIN_OK) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

#if defined(CV_USE_SECP256K1)
    uint8_t digest[32];
    cv_keccak256(raw_tx, raw_tx_len, digest);

    secp256k1_context *ctx = cv_secp256k1_context();
    if (ctx == NULL) {
        return CV_COIN_ERR_SIGN_FAIL;
    }

    secp256k1_ecdsa_recoverable_signature rsig;
    int recid = 0;
    cv_coin_err_t ret = CV_COIN_ERR_SIGN_FAIL;

    if (secp256k1_ecdsa_sign_recoverable(ctx, &rsig, digest, hd_key->privkey, NULL, NULL) == 1 &&
        secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx, sig_out, &recid, &rsig) == 1) {
        /* Check the result before it leaves: a glitched signature can leak the key. */
        secp256k1_pubkey own, got;
        if (secp256k1_ec_pubkey_create(ctx, &own, hd_key->privkey) == 1 &&
            secp256k1_ecdsa_recover(ctx, &got, &rsig, digest) == 1 &&
            secp256k1_ec_pubkey_cmp(ctx, &own, &got) == 0) {
            sig_out[64] = (uint8_t)recid; /* EIP-1559 y_parity (0 or 1) */
            *sig_len_io = 65U;
            ret = CV_COIN_OK;
        }
    }
    if (ret != CV_COIN_OK) {
        cv_secure_zeroize(sig_out, 65U);
    }

    cv_secure_zeroize(&rsig, sizeof(rsig));
    secp256k1_context_destroy(ctx);
    return ret;
#else
    return CV_COIN_ERR_SIGN_FAIL;
#endif
}

static const cv_coin_adapter_t g_eth_adapter = {
    .coin_id = CV_COIN_ID_ETH,
    .slip44_coin_type = 60U,
    .curve = CV_CURVE_SECP256K1,
    .symbol = "ETH",
    .name = "Ethereum",
    .parse_tx = eth_parse_tx,
    .derive_address = eth_derive_address,
    .sign_tx = eth_sign_tx
};

/* =========================================================================
 * 3. SOLANA ADAPTER (Ed25519 SLIP-0010 Message Clear-Signing)
 * ========================================================================= */
static cv_coin_err_t sol_parse_tx(
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    cv_clear_sign_summary_t *summary)
{
    if (raw_tx == NULL || summary == NULL || raw_tx_len < 40U) {
        return CV_COIN_ERR_PARSE_FAIL;
    }
    memset(summary, 0, sizeof(*summary));
    snprintf(summary->network, sizeof(summary->network), "Solana");
    snprintf(summary->token_symbol, sizeof(summary->token_symbol), "SOL");

    /* Reject v0 versioned messages (high bit set) until ALT verification is added */
    if ((raw_tx[0] & 0x80U) != 0U) {
        summary->warning_flags |= (CV_WARN_UNKNOWN_CONTRACT | CV_WARN_BLIND_SIGN_BLOCKED);
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    uint8_t num_req_sigs   = raw_tx[0];
    uint8_t num_ro_signed  = raw_tx[1];
    uint8_t num_ro_unsigned = raw_tx[2];
    uint8_t num_accts      = raw_tx[3];

    if (num_accts < 3U || num_accts > 32U ||
        num_req_sigs == 0U || num_req_sigs > num_accts ||
        num_ro_signed > num_req_sigs ||
        ((size_t)num_req_sigs + (size_t)num_ro_unsigned) > (size_t)num_accts) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    size_t accts_offset = 4U;
    size_t bh_offset = accts_offset + ((size_t)num_accts * 32U);
    size_t ix_offset = bh_offset + 32U;
    if (ix_offset + 2U > raw_tx_len) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    uint8_t ix_count = raw_tx[ix_offset++];
    if (ix_count != 1U) {
        summary->warning_flags |= (CV_WARN_UNKNOWN_CONTRACT | CV_WARN_BLIND_SIGN_BLOCKED);
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    uint8_t prog_idx = raw_tx[ix_offset++];
    if (prog_idx >= num_accts || ix_offset >= raw_tx_len) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    /* Verify program ID is SystemProgram (32 zero bytes) */
    const uint8_t *prog_key = raw_tx + accts_offset + ((size_t)prog_idx * 32U);
    uint8_t prog_or = 0U;
    for (size_t i = 0; i < 32U; i++) {
        prog_or |= prog_key[i];
    }
    if (prog_or != 0U) {
        summary->warning_flags |= (CV_WARN_UNKNOWN_CONTRACT | CV_WARN_BLIND_SIGN_BLOCKED);
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    uint8_t ix_acct_count = raw_tx[ix_offset++];
    /* SystemProgram::Transfer takes exact 2 accounts: [from_signer, to] */
    if (ix_acct_count != 2U || ix_offset + 3U > raw_tx_len) {
        return CV_COIN_ERR_PARSE_FAIL;
    }
    uint8_t src_idx  = raw_tx[ix_offset];
    uint8_t dest_idx = raw_tx[ix_offset + 1U];
    ix_offset += 2U;
    if (src_idx >= num_req_sigs || dest_idx >= num_accts) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    uint8_t data_len = raw_tx[ix_offset++];
    /* Exact length check: reject trailing bytes */
    if (data_len != 12U || (ix_offset + 12U) != raw_tx_len) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

    /* SystemProgram::Transfer opcode == 2 (uint32 LE) */
    uint32_t opcode = (uint32_t)raw_tx[ix_offset] |
                      ((uint32_t)raw_tx[ix_offset + 1U] << 8) |
                      ((uint32_t)raw_tx[ix_offset + 2U] << 16) |
                      ((uint32_t)raw_tx[ix_offset + 3U] << 24);
    if (opcode != 2U) {
        summary->warning_flags |= CV_WARN_BLIND_SIGN_BLOCKED;
        return CV_COIN_ERR_BLIND_SIGN_REFUSED;
    }

    uint64_t lamports = read_u64_le(raw_tx + ix_offset + 4U);
    const uint8_t *dest_key = raw_tx + accts_offset + ((size_t)dest_idx * 32U);

    if (!base58_encode_32(dest_key, summary->recipient, sizeof(summary->recipient))) {
        return CV_COIN_ERR_PARSE_FAIL;
    }
    snprintf(summary->amount, sizeof(summary->amount), "%llu.%09llu SOL",
             (unsigned long long)(lamports / 1000000000ULL),
             (unsigned long long)(lamports % 1000000000ULL));
    snprintf(summary->fee, sizeof(summary->fee), "%u lamports",
             5000U * (unsigned)num_req_sigs);
    return CV_COIN_OK;
}

static cv_coin_err_t sol_derive_address(
    const cv_hd_key_t *hd_key,
    uint32_t address_type,
    char *addr_out,
    size_t addr_max_len)
{
    (void)address_type;
    if (hd_key == NULL || addr_out == NULL || addr_max_len < 45U) {
        return CV_COIN_ERR_INVALID_ARG;
    }
#if defined(CV_USE_LIBSODIUM)
    uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
    cv_coin_err_t ret = CV_COIN_ERR_SIGN_FAIL;

    if (crypto_sign_ed25519_seed_keypair(pk, sk, hd_key->privkey) == 0 &&
        base58_encode_32(pk, addr_out, addr_max_len)) {
        ret = CV_COIN_OK;
    }
    cv_secure_zeroize(sk, sizeof(sk));
    return ret;
#else
    return CV_COIN_ERR_SIGN_FAIL;
#endif
}

static cv_coin_err_t sol_sign_tx(
    const cv_hd_key_t *hd_key,
    const uint8_t *raw_tx,
    size_t raw_tx_len,
    uint8_t *sig_out,
    size_t *sig_len_io)
{
    if (hd_key == NULL || raw_tx == NULL || sig_out == NULL ||
        sig_len_io == NULL || *sig_len_io < 64U) {
        return CV_COIN_ERR_INVALID_ARG;
    }

    cv_clear_sign_summary_t check_summary;
    if (sol_parse_tx(raw_tx, raw_tx_len, &check_summary) != CV_COIN_OK) {
        return CV_COIN_ERR_PARSE_FAIL;
    }

#if defined(CV_USE_LIBSODIUM)
    uint8_t pk[crypto_sign_ed25519_PUBLICKEYBYTES];
    uint8_t sk[crypto_sign_ed25519_SECRETKEYBYTES];
    unsigned long long siglen = 0ULL;
    cv_coin_err_t ret = CV_COIN_ERR_SIGN_FAIL;

    if (crypto_sign_ed25519_seed_keypair(pk, sk, hd_key->privkey) == 0 &&
        crypto_sign_ed25519_detached(sig_out, &siglen, raw_tx, raw_tx_len, sk) == 0 &&
        siglen == 64ULL &&
        crypto_sign_ed25519_verify_detached(sig_out, raw_tx, raw_tx_len, pk) == 0) {
        *sig_len_io = 64U;
        ret = CV_COIN_OK;
    } else {
        cv_secure_zeroize(sig_out, 64U);
    }

    cv_secure_zeroize(sk, sizeof(sk));
    return ret;
#else
    return CV_COIN_ERR_SIGN_FAIL;
#endif
}

static const cv_coin_adapter_t g_sol_adapter = {
    .coin_id = CV_COIN_ID_SOL,
    .slip44_coin_type = 501U,
    .curve = CV_CURVE_ED25519,
    .symbol = "SOL",
    .name = "Solana",
    .parse_tx = sol_parse_tx,
    .derive_address = sol_derive_address,
    .sign_tx = sol_sign_tx
};

/* =========================================================================
 * Registry Management API
 * ========================================================================= */
cv_coin_err_t cv_coin_registry_init(void)
{
    g_adapter_count = 0U;
    memset(g_adapters, 0, sizeof(g_adapters));

    cv_coin_err_t rc = cv_coin_register(&g_btc_adapter);
    if (rc != CV_COIN_OK) return rc;
    rc = cv_coin_register(&g_eth_adapter);
    if (rc != CV_COIN_OK) return rc;
    return cv_coin_register(&g_sol_adapter);
}

cv_coin_err_t cv_coin_register(const cv_coin_adapter_t *adapter)
{
    if (adapter == NULL || adapter->parse_tx == NULL ||
        adapter->derive_address == NULL || adapter->sign_tx == NULL ||
        adapter->symbol == NULL || adapter->name == NULL) {
        return CV_COIN_ERR_INVALID_ARG;
    }
    if (g_adapter_count >= CV_COIN_MAX_ADAPTERS) {
        return CV_COIN_ERR_REGISTRY_FULL;
    }
    for (size_t i = 0; i < g_adapter_count; i++) {
        if (g_adapters[i]->coin_id == adapter->coin_id) {
            return CV_COIN_ERR_INVALID_ARG;
        }
    }
    g_adapters[g_adapter_count++] = adapter;
    return CV_COIN_OK;
}

const cv_coin_adapter_t *cv_coin_find_by_id(uint16_t coin_id)
{
    for (size_t i = 0; i < g_adapter_count; i++) {
        if (g_adapters[i]->coin_id == coin_id) {
            return g_adapters[i];
        }
    }
    return NULL;
}

size_t cv_coin_list(const cv_coin_adapter_t **out_list, size_t max_items)
{
    if (out_list == NULL || max_items == 0U) {
        return g_adapter_count;
    }
    size_t n = (g_adapter_count < max_items) ? g_adapter_count : max_items;
    for (size_t i = 0; i < n; i++) {
        out_list[i] = g_adapters[i];
    }
    return n;
}
