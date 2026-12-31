/**
 * @file cv_entropy_bip39.c
 * @brief Multi-source hardware TRNG conditioning, MIT trezor-crypto BIP-39 &
 *        SLIP-39 Shamir Secret Sharing, BIP-39 Passphrase (Hidden Wallets),
 *        BIP-32/SLIP-0010 HD derivation, Keccak-256, and constant-time utilities.
 */

#include "cv_entropy_bip39.h"

#include <string.h>

#include "mbedtls/md.h"
#include "mbedtls/pkcs5.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/sha256.h"

#if !defined(CV_USE_TREZOR_CRYPTO) || !defined(CV_USE_SECP256K1)
#error "Crypto backends are mandatory: refusing to build with stubs"
#endif

#if defined(CV_USE_TREZOR_CRYPTO)
#include "bip39.h"
#include "sha3.h"
#include "shamir.h"
#include "slip39.h"
#endif

#if defined(CV_USE_LIBWALLY)
#include "wally_bip32.h"
#include "wally_bip39.h"
#elif defined(CV_USE_SECP256K1)
#include <secp256k1.h>
#endif

#if defined(CV_USE_LIBSODIUM)
#include <sodium.h>
#endif

#define CV_TRNG_CHUNK_BYTES         (32U)
#define CV_BIP39_PBKDF2_ITERS       (2048U)
#define CV_BIP39_MAX_PASSPHRASE_LEN (128U)

/* SLIP-0039 constants */
#define CV_SLIP39_RADIX_BITS        (10U)
#define CV_SLIP39_CHECKSUM_WORDS    (3U)
#define CV_SLIP39_METADATA_WORDS    (4U)
#define CV_SLIP39_MIN_WORDS         (20U) /* 128-bit secret: 4 meta + 13 data + 3 cksum */
#define CV_SLIP39_MAX_WORDS         (33U) /* 256-bit secret: 4 meta + 26 data + 3 cksum */
#define CV_SLIP39_DIGEST_INDEX      (254U)
#define CV_SLIP39_SECRET_INDEX      (255U)
#define CV_SLIP39_DIGEST_LEN        (4U)
#define CV_SLIP39_BASE_ITER_COUNT   (10000U)
#define CV_SLIP39_ROUND_COUNT       (4U)

static const uint8_t CV_ENTROPY_DOMAIN_TAG[] = "ColdVault-TRNG-Mix-v1";

void cv_secure_zeroize(void *buf, size_t len)
{
    if (buf != NULL && len > 0U) {
        mbedtls_platform_zeroize(buf, len);
    }
}

void cv_memzero(void *buf, size_t len)
{
    cv_secure_zeroize(buf, len);
}

const char *cv_bip39_word_at(uint16_t index)
{
#if defined(CV_USE_TREZOR_CRYPTO)
    if (index >= BIP39_WORD_COUNT) {
        return NULL;
    }
    return mnemonic_get_word((int)index);
#else
    (void)index;
    return NULL;
#endif
}

bool cv_csprng_uniform(const cv_trng_hal_t *hal, uint32_t bound, uint32_t *out)
{
    if (bound == 0U || out == NULL) {
        return false;
    }
    if (bound == 1U) {
        *out = 0U;
        return true;
    }
    /* Rejection sampling threshold: (2^32) % bound == (-bound) % bound */
    uint32_t threshold = (uint32_t)(0U - bound) % bound;
    uint8_t raw[32];
    for (unsigned int attempt = 0U; attempt < 64U; attempt++) {
        if (cv_generate_conditioned_entropy(hal, NULL, 0U, raw, sizeof(raw)) != CV_CRYPTO_OK) {
            cv_memzero(raw, sizeof(raw));
            return false;
        }
        for (size_t off = 0U; off + 4U <= sizeof(raw); off += 4U) {
            uint32_t v = ((uint32_t)raw[off] << 24) |
                         ((uint32_t)raw[off + 1U] << 16) |
                         ((uint32_t)raw[off + 2U] << 8) |
                         (uint32_t)raw[off + 3U];
            if (v >= threshold) {
                *out = v % bound;
                cv_memzero(raw, sizeof(raw));
                return true;
            }
        }
    }
    cv_memzero(raw, sizeof(raw));
    return false;
}

int cv_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len)
{
    if (a == NULL || b == NULL) {
        return -1;
    }
#if defined(CV_USE_LIBSODIUM)
    return sodium_memcmp(a, b, len);
#else
    volatile uint8_t diff = 0U;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return (int)diff;
#endif
}

void cv_hd_key_zeroize(cv_hd_key_t *key)
{
    if (key != NULL) {
        cv_secure_zeroize(key, sizeof(*key));
    }
}

/* =========================================================================
 * Keccak-256 (delegates to MIT-licensed trezor-crypto sha3.c)
 * ========================================================================= */
void cv_keccak256(const uint8_t *in, size_t in_len, uint8_t out[32])
{
    keccak_256(in, in_len, out);
}

/* =========================================================================
 * Platform Local TRNG & 3-Source Hardware TRNG Conditioning
 * ========================================================================= */
static int platform_fill_random(uint8_t *out, size_t len)
{
    return cv_platform_random(out, len);
}

static bool trng_sample_healthy(const uint8_t *sample, size_t len)
{
    if (sample == NULL || len < 16U) {
        return false;
    }
    uint8_t first = sample[0];
    uint8_t diff_acc = 0U;
    uint8_t or_acc = 0U;
    for (size_t i = 0; i < len; i++) {
        diff_acc |= (uint8_t)(sample[i] ^ first);
        or_acc   |= sample[i];
    }
    return (diff_acc != 0U) && (or_acc != 0U);
}

cv_crypto_err_t cv_generate_conditioned_entropy(
    const cv_trng_hal_t *hal,
    const uint8_t *user_entropy,
    size_t user_len,
    uint8_t *out_entropy,
    size_t out_len)
{
    if (hal == NULL || hal->se050_get_random == NULL ||
        hal->atecc_get_random == NULL || out_entropy == NULL) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }
    if (out_len != CV_ENTROPY_128_BYTES && out_len != CV_ENTROPY_256_BYTES) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }
    if (user_entropy == NULL && user_len > 0U) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

    cv_crypto_err_t ret = CV_CRYPTO_ERR_TRNG_FAIL;
    uint8_t mcu_rand[CV_TRNG_CHUNK_BYTES];
    uint8_t se050_rand[CV_TRNG_CHUNK_BYTES];
    uint8_t atecc_rand[CV_TRNG_CHUNK_BYTES];
    uint8_t digest[32];

    memset(mcu_rand, 0, sizeof(mcu_rand));
    memset(se050_rand, 0, sizeof(se050_rand));
    memset(atecc_rand, 0, sizeof(atecc_rand));
    memset(digest, 0, sizeof(digest));

    mbedtls_sha256_context sha_ctx;
    mbedtls_sha256_init(&sha_ctx);

    if (platform_fill_random(mcu_rand, sizeof(mcu_rand)) != 0) {
        ret = CV_CRYPTO_ERR_TRNG_FAIL;
        goto cleanup;
    }
    if (!trng_sample_healthy(mcu_rand, sizeof(mcu_rand))) {
        ret = CV_CRYPTO_ERR_HEALTH_CHECK;
        goto cleanup;
    }

    if (hal->se050_get_random(se050_rand, sizeof(se050_rand)) != 0) {
        ret = CV_CRYPTO_ERR_TRNG_FAIL;
        goto cleanup;
    }
    if (!trng_sample_healthy(se050_rand, sizeof(se050_rand))) {
        ret = CV_CRYPTO_ERR_HEALTH_CHECK;
        goto cleanup;
    }

    if (hal->atecc_get_random(atecc_rand, sizeof(atecc_rand)) != 0) {
        ret = CV_CRYPTO_ERR_TRNG_FAIL;
        goto cleanup;
    }
    if (!trng_sample_healthy(atecc_rand, sizeof(atecc_rand))) {
        ret = CV_CRYPTO_ERR_HEALTH_CHECK;
        goto cleanup;
    }

    /* Cross-source independence check: reject identical 256-bit samples */
    if (cv_ct_memcmp(mcu_rand, se050_rand, CV_TRNG_CHUNK_BYTES) == 0 ||
        cv_ct_memcmp(mcu_rand, atecc_rand, CV_TRNG_CHUNK_BYTES) == 0 ||
        cv_ct_memcmp(se050_rand, atecc_rand, CV_TRNG_CHUNK_BYTES) == 0) {
        ret = CV_CRYPTO_ERR_HEALTH_CHECK;
        goto cleanup;
    }

    if (mbedtls_sha256_starts(&sha_ctx, 0) != 0 ||
        mbedtls_sha256_update(&sha_ctx, CV_ENTROPY_DOMAIN_TAG, sizeof(CV_ENTROPY_DOMAIN_TAG) - 1U) != 0 ||
        mbedtls_sha256_update(&sha_ctx, mcu_rand, sizeof(mcu_rand)) != 0 ||
        mbedtls_sha256_update(&sha_ctx, se050_rand, sizeof(se050_rand)) != 0 ||
        mbedtls_sha256_update(&sha_ctx, atecc_rand, sizeof(atecc_rand)) != 0) {
        ret = CV_CRYPTO_ERR_KDF_FAIL;
        goto cleanup;
    }

    if (user_entropy != NULL && user_len > 0U) {
        if (mbedtls_sha256_update(&sha_ctx, user_entropy, user_len) != 0) {
            ret = CV_CRYPTO_ERR_KDF_FAIL;
            goto cleanup;
        }
    }

    if (mbedtls_sha256_finish(&sha_ctx, digest) != 0) {
        ret = CV_CRYPTO_ERR_KDF_FAIL;
        goto cleanup;
    }

    memcpy(out_entropy, digest, out_len);
    ret = CV_CRYPTO_OK;

cleanup:
    mbedtls_sha256_free(&sha_ctx);
    cv_secure_zeroize(mcu_rand, sizeof(mcu_rand));
    cv_secure_zeroize(se050_rand, sizeof(se050_rand));
    cv_secure_zeroize(atecc_rand, sizeof(atecc_rand));
    cv_secure_zeroize(digest, sizeof(digest));
    return ret;
}

/* =========================================================================
 * BIP-39 Mnemonic Generation, Validation & Passphrase Hidden Wallets
 * (Backed by MIT-licensed trezor-crypto 2048-word English wordlist)
 * ========================================================================= */
cv_crypto_err_t cv_bip39_generate_mnemonic(
    const uint8_t *entropy,
    size_t entropy_len,
    char *mnemonic_out,
    size_t mnemonic_max_len)
{
    if (entropy == NULL || mnemonic_out == NULL || mnemonic_max_len == 0U) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }
    if (entropy_len != CV_ENTROPY_128_BYTES && entropy_len != CV_ENTROPY_256_BYTES) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

#if defined(CV_USE_TREZOR_CRYPTO)
    const char *m = mnemonic_from_data(entropy, entropy_len);
    if (m == NULL) {
        mnemonic_clear();
        return CV_CRYPTO_ERR_BIP39_INVALID;
    }
    size_t len = strlen(m);
    if (len + 1U > mnemonic_max_len) {
        mnemonic_clear();
        return CV_CRYPTO_ERR_INVALID_ARG;
    }
    memcpy(mnemonic_out, m, len + 1U);
    /* Immediately zeroize trezor-crypto's static mnemonic buffer */
    mnemonic_clear();
    return CV_CRYPTO_OK;
#elif defined(CV_USE_LIBWALLY)
    char *wally_mnemonic = NULL;
    int rc = bip39_mnemonic_from_bytes(NULL, entropy, entropy_len, &wally_mnemonic);
    if (rc != WALLY_OK || wally_mnemonic == NULL) {
        return CV_CRYPTO_ERR_BIP39_INVALID;
    }
    size_t len = strlen(wally_mnemonic);
    if (len + 1U > mnemonic_max_len) {
        cv_secure_zeroize(wally_mnemonic, len);
        wally_free_string(wally_mnemonic);
        return CV_CRYPTO_ERR_INVALID_ARG;
    }
    memcpy(mnemonic_out, wally_mnemonic, len + 1U);
    cv_secure_zeroize(wally_mnemonic, len);
    wally_free_string(wally_mnemonic);
    return CV_CRYPTO_OK;
#else
    mnemonic_out[0] = '\0';
    return CV_CRYPTO_ERR_UNSUPPORTED;
#endif
}

cv_crypto_err_t cv_bip39_validate_mnemonic(const char *mnemonic)
{
    if (mnemonic == NULL || mnemonic[0] == '\0') {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

#if defined(CV_USE_TREZOR_CRYPTO)
    return (mnemonic_check(mnemonic) != 0) ? CV_CRYPTO_OK : CV_CRYPTO_ERR_BIP39_INVALID;
#elif defined(CV_USE_LIBWALLY)
    return (bip39_mnemonic_validate(NULL, mnemonic) == WALLY_OK)
               ? CV_CRYPTO_OK
               : CV_CRYPTO_ERR_BIP39_INVALID;
#else
    return CV_CRYPTO_ERR_UNSUPPORTED;
#endif
}

size_t cv_bip39_entropy(const char *mnemonic, uint8_t out[CV_ENTROPY_256_BYTES])
{
    size_t len = 0U;
    memset(out, 0, CV_ENTROPY_256_BYTES);
#if defined(CV_USE_TREZOR_CRYPTO)
    uint8_t bits[CV_ENTROPY_256_BYTES + 1U];       /* entropy, then its checksum */
    if (cv_bip39_validate_mnemonic(mnemonic) == CV_CRYPTO_OK) {
        size_t n = (size_t)mnemonic_to_bits(mnemonic, bits);
        len = (n == 132U) ? CV_ENTROPY_128_BYTES : ((n == 264U) ? CV_ENTROPY_256_BYTES : 0U);
        memcpy(out, bits, len);
    }
    cv_secure_zeroize(bits, sizeof(bits));
#else
    (void)mnemonic;
#endif
    return len;
}

cv_crypto_err_t cv_bip39_mnemonic_to_seed(
    const char *mnemonic,
    const char *passphrase,
    uint8_t seed_out[CV_BIP39_SEED_LEN])
{
    if (mnemonic == NULL || seed_out == NULL) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

    size_t mnemonic_len = strlen(mnemonic);
    size_t pass_len = (passphrase != NULL) ? strlen(passphrase) : 0U;
    if (mnemonic_len == 0U || pass_len > CV_BIP39_MAX_PASSPHRASE_LEN) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

    static const char prefix[] = "mnemonic";
    uint8_t salt[sizeof(prefix) - 1U + CV_BIP39_MAX_PASSPHRASE_LEN];
    size_t salt_len = (sizeof(prefix) - 1U) + pass_len;

    memcpy(salt, prefix, sizeof(prefix) - 1U);
    if (pass_len > 0U) {
        memcpy(salt + (sizeof(prefix) - 1U), passphrase, pass_len);
    }

    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA512,
        (const unsigned char *)mnemonic, mnemonic_len,
        salt, salt_len,
        CV_BIP39_PBKDF2_ITERS,
        CV_BIP39_SEED_LEN,
        seed_out);

    cv_secure_zeroize(salt, sizeof(salt));

    if (rc != 0) {
        cv_secure_zeroize(seed_out, CV_BIP39_SEED_LEN);
        return CV_CRYPTO_ERR_KDF_FAIL;
    }
    return CV_CRYPTO_OK;
}

cv_crypto_err_t cv_bip39_derive_wallet_seed(
    const char *mnemonic,
    char *passphrase_buf,
    size_t passphrase_len,
    bool use_passphrase,
    uint8_t seed_out[CV_BIP39_SEED_LEN])
{
    if (mnemonic == NULL || seed_out == NULL) {
        if (passphrase_buf != NULL && passphrase_len > 0U) {
            cv_secure_zeroize(passphrase_buf, passphrase_len);
        }
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

    cv_crypto_err_t ret = cv_bip39_validate_mnemonic(mnemonic);
    if (ret == CV_CRYPTO_OK) {
        const char *effective_pass = (use_passphrase && passphrase_buf != NULL)
                                         ? passphrase_buf
                                         : "";
        ret = cv_bip39_mnemonic_to_seed(mnemonic, effective_pass, seed_out);
    }

    /* SECURITY INVARIANT: Always wipe caller's passphrase buffer before returning */
    if (passphrase_buf != NULL && passphrase_len > 0U) {
        cv_secure_zeroize(passphrase_buf, passphrase_len);
    }
    return ret;
}

/* =========================================================================
 * SLIP-39 Shamir Secret Sharing (Backed by MIT trezor-crypto shamir.c & slip39.c)
 * Implements SLIP-0039 RS1024 BCH checksum, 4-round Feistel encryption,
 * HMAC-SHA256 digest share (index 254), and GF(256) Shamir interpolation.
 * ========================================================================= */
#if defined(CV_USE_TREZOR_CRYPTO)
static uint32_t slip39_rs1024_polymod(const uint16_t *values, size_t len)
{
    static const uint32_t GEN[10] = {
        0x00e0e040U, 0x01c1c080U, 0x03838100U, 0x07070200U, 0x0e0e0009U,
        0x1c0c2412U, 0x38086c24U, 0x3090fc48U, 0x21b1f890U, 0x03f3f120U
    };
    static const uint8_t CS[] = "shamir";

    uint32_t chk = 1U;
    for (size_t i = 0U; i < sizeof(CS) - 1U; i++) {
        uint32_t b = chk >> 20;
        chk = ((chk & 0xFFFFFU) << 10) ^ (uint32_t)CS[i];
        for (unsigned int bit = 0U; bit < 10U; bit++) {
            if (((b >> bit) & 1U) != 0U) {
                chk ^= GEN[bit];
            }
        }
    }
    for (size_t i = 0U; i < len; i++) {
        uint32_t b = chk >> 20;
        chk = ((chk & 0xFFFFFU) << 10) ^ (uint32_t)(values[i] & 0x3FFU);
        for (unsigned int bit = 0U; bit < 10U; bit++) {
            if (((b >> bit) & 1U) != 0U) {
                chk ^= GEN[bit];
            }
        }
    }
    return chk;
}

static void slip39_create_checksum(uint16_t *words, size_t data_words)
{
    words[data_words + 0U] = 0U;
    words[data_words + 1U] = 0U;
    words[data_words + 2U] = 0U;
    uint32_t polymod = slip39_rs1024_polymod(words, data_words + 3U) ^ 1U;
    words[data_words + 0U] = (uint16_t)((polymod >> 20) & 0x3FFU);
    words[data_words + 1U] = (uint16_t)((polymod >> 10) & 0x3FFU);
    words[data_words + 2U] = (uint16_t)(polymod & 0x3FFU);
}

static bool slip39_verify_checksum(const uint16_t *words, size_t total_words)
{
    return slip39_rs1024_polymod(words, total_words) == 1U;
}

static bool slip39_feistel_round(
    uint8_t round_idx,
    const char *passphrase,
    uint8_t iter_exp,
    uint16_t identifier,
    const uint8_t *r_half,
    size_t half_len,
    uint8_t *f_out)
{
    size_t pass_len = (passphrase != NULL) ? strlen(passphrase) : 0U;
    if (pass_len > CV_BIP39_MAX_PASSPHRASE_LEN) {
        return false;
    }

    uint8_t pwd[1U + CV_BIP39_MAX_PASSPHRASE_LEN];
    pwd[0] = round_idx;
    if (pass_len > 0U) {
        memcpy(pwd + 1U, passphrase, pass_len);
    }

    /* Salt = "shamir" || identifier_be16 || r_half */
    uint8_t salt[6U + 2U + 16U];
    memcpy(salt, "shamir", 6U);
    salt[6] = (uint8_t)((identifier >> 8) & 0xFFU);
    salt[7] = (uint8_t)(identifier & 0xFFU);
    memcpy(salt + 8U, r_half, half_len);

    uint32_t iters = (CV_SLIP39_BASE_ITER_COUNT << iter_exp) / CV_SLIP39_ROUND_COUNT;
    int rc = mbedtls_pkcs5_pbkdf2_hmac_ext(
        MBEDTLS_MD_SHA256,
        pwd, 1U + pass_len,
        salt, 8U + half_len,
        iters,
        (uint32_t)half_len,
        f_out);

    cv_secure_zeroize(pwd, sizeof(pwd));
    cv_secure_zeroize(salt, sizeof(salt));
    return (rc == 0);
}

static bool slip39_crypt_master_secret(
    bool encrypt,
    const uint8_t *in,
    size_t len,
    const char *passphrase,
    uint8_t iter_exp,
    uint16_t identifier,
    uint8_t *out)
{
    size_t half = len / 2U;
    uint8_t L[16], R[16], F[16], next_R[16];
    memcpy(L, in, half);
    memcpy(R, in + half, half);

    bool ok = true;
    for (unsigned int step = 0U; step < CV_SLIP39_ROUND_COUNT; step++) {
        uint8_t r_idx = encrypt ? (uint8_t)step : (uint8_t)(CV_SLIP39_ROUND_COUNT - 1U - step);
        if (!slip39_feistel_round(r_idx, passphrase, iter_exp, identifier, R, half, F)) {
            ok = false;
            break;
        }
        for (size_t i = 0U; i < half; i++) {
            next_R[i] = (uint8_t)(L[i] ^ F[i]);
        }
        memcpy(L, R, half);
        memcpy(R, next_R, half);
    }

    if (ok) {
        memcpy(out, R, half);
        memcpy(out + half, L, half);
    }
    cv_secure_zeroize(L, sizeof(L));
    cv_secure_zeroize(R, sizeof(R));
    cv_secure_zeroize(F, sizeof(F));
    cv_secure_zeroize(next_R, sizeof(next_R));
    return ok;
}

static bool slip39_compute_digest(
    const uint8_t *random_part,
    size_t random_len,
    const uint8_t *shared_secret,
    size_t secret_len,
    uint8_t digest4[CV_SLIP39_DIGEST_LEN])
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return false;
    }
    uint8_t mac[32];
    int rc = mbedtls_md_hmac(md, random_part, random_len, shared_secret, secret_len, mac);
    if (rc == 0) {
        memcpy(digest4, mac, CV_SLIP39_DIGEST_LEN);
    }
    cv_secure_zeroize(mac, sizeof(mac));
    return (rc == 0);
}

static bool slip39_encode_share_words(
    uint16_t identifier,
    uint8_t iter_exp,
    uint8_t member_idx,
    uint8_t member_threshold,
    const uint8_t *share_val,
    size_t val_len,
    char *mnemonic_out,
    size_t max_len)
{
    /* 128-bit -> 13 value words (130 bits, 2 leading 0 bits); 256-bit -> 26 value words (260 bits, 4 leading 0 bits) */
    size_t val_words = (val_len == 16U) ? 13U : 26U;
    size_t pad_bits  = (val_words * 10U) - (val_len * 8U);
    uint16_t words[CV_SLIP39_MAX_WORDS];

    words[0] = (uint16_t)((identifier >> 5) & 0x3FFU);
    words[1] = (uint16_t)(((identifier & 0x1FU) << 5) | (iter_exp & 0x1FU));
    words[2] = 0U; /* group_index=0, group_threshold-1=0, group_count-1=0 (top 2 bits) */
    words[3] = (uint16_t)(((uint16_t)(member_idx & 0x0FU) << 4) |
                          (uint16_t)((member_threshold - 1U) & 0x0FU));

    uint32_t acc = 0U;
    unsigned int bits = (unsigned int)pad_bits;
    size_t wpos = CV_SLIP39_METADATA_WORDS;
    for (size_t i = 0U; i < val_len; i++) {
        acc = (acc << 8) | share_val[i];
        bits += 8U;
        while (bits >= 10U) {
            bits -= 10U;
            words[wpos++] = (uint16_t)((acc >> bits) & 0x3FFU);
        }
    }

    slip39_create_checksum(words, wpos);
    size_t total_words = wpos + CV_SLIP39_CHECKSUM_WORDS;

    size_t out_pos = 0U;
    for (size_t i = 0U; i < total_words; i++) {
        const char *w = get_word(words[i]);
        if (w == NULL) {
            cv_secure_zeroize(words, sizeof(words));
            return false;
        }
        size_t wlen = strlen(w);
        if (out_pos + wlen + 2U > max_len) {
            cv_secure_zeroize(words, sizeof(words));
            return false;
        }
        if (i > 0U) {
            mnemonic_out[out_pos++] = ' ';
        }
        memcpy(mnemonic_out + out_pos, w, wlen);
        out_pos += wlen;
    }
    mnemonic_out[out_pos] = '\0';
    cv_secure_zeroize(words, sizeof(words));
    return true;
}

typedef struct {
    uint16_t identifier;
    uint8_t  iter_exp;
    uint8_t  member_idx;
    uint8_t  member_threshold;
    uint8_t  value[32];
    size_t   val_len;
} cv_slip39_parsed_share_t;

static bool slip39_decode_share_words(const char *mnemonic, cv_slip39_parsed_share_t *out)
{
    if (mnemonic == NULL || out == NULL) {
        return false;
    }
    uint16_t words[CV_SLIP39_MAX_WORDS];
    size_t wcount = 0U;
    const char *p = mnemonic;

    while (*p != '\0') {
        while (*p == ' ') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ' ') p++;
        size_t wlen = (size_t)(p - start);
        if (wcount >= CV_SLIP39_MAX_WORDS || wlen == 0U || wlen > 16U) {
            cv_secure_zeroize(words, sizeof(words));
            return false;
        }
        uint16_t idx = 0U;
        if (!word_index(&idx, start, (uint8_t)wlen)) {
            cv_secure_zeroize(words, sizeof(words));
            return false;
        }
        words[wcount++] = idx;
    }

    if ((wcount != CV_SLIP39_MIN_WORDS && wcount != CV_SLIP39_MAX_WORDS) ||
        !slip39_verify_checksum(words, wcount)) {
        cv_secure_zeroize(words, sizeof(words));
        return false;
    }

    out->identifier       = (uint16_t)(((words[0] & 0x3FFU) << 5) | ((words[1] >> 5) & 0x1FU));
    out->iter_exp         = (uint8_t)(words[1] & 0x1FU);
    /* Require single-group mode (group_idx=0, group_threshold=1, group_count=1) */
    if (words[2] != 0U || (words[3] >> 8) != 0U) {
        cv_secure_zeroize(words, sizeof(words));
        return false;
    }
    out->member_idx       = (uint8_t)((words[3] >> 4) & 0x0FU);
    out->member_threshold = (uint8_t)((words[3] & 0x0FU) + 1U);

    size_t val_words = wcount - CV_SLIP39_METADATA_WORDS - CV_SLIP39_CHECKSUM_WORDS;
    size_t val_len   = (val_words == 13U) ? 16U : 32U;
    size_t pad_bits  = (val_words * 10U) - (val_len * 8U);

    /* Leading padding bits in first value word MUST be 0 */
    uint16_t pad_mask = (uint16_t)(((1U << pad_bits) - 1U) << (10U - pad_bits));
    if ((words[CV_SLIP39_METADATA_WORDS] & pad_mask) != 0U) {
        cv_secure_zeroize(words, sizeof(words));
        return false;
    }

    uint32_t acc = 0U;
    unsigned int bits = 0U;
    size_t bpos = 0U;
    for (size_t i = 0U; i < val_words; i++) {
        uint16_t w = words[CV_SLIP39_METADATA_WORDS + i];
        unsigned int wbits = (i == 0U) ? (10U - (unsigned int)pad_bits) : 10U;
        uint16_t wmask = (uint16_t)((1U << wbits) - 1U);
        acc = (acc << wbits) | (uint32_t)(w & wmask);
        bits += wbits;
        while (bits >= 8U && bpos < val_len) {
            bits -= 8U;
            out->value[bpos++] = (uint8_t)((acc >> bits) & 0xFFU);
        }
    }

    out->val_len = val_len;
    cv_secure_zeroize(words, sizeof(words));
    return (bpos == val_len);
}
#endif /* CV_USE_TREZOR_CRYPTO */

cv_crypto_err_t cv_slip39_split(
    const cv_trng_hal_t *trng_hal,
    const uint8_t *master_secret,
    size_t secret_len,
    const char *passphrase,
    uint8_t threshold,
    uint8_t share_count,
    char shares_out[][CV_SLIP39_MAX_MNEMONIC_LEN])
{
    if (trng_hal == NULL || master_secret == NULL || shares_out == NULL ||
        (secret_len != CV_ENTROPY_128_BYTES && secret_len != CV_ENTROPY_256_BYTES) ||
        threshold == 0U || share_count < threshold || share_count > CV_SLIP39_MAX_SHARES) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

#if defined(CV_USE_TREZOR_CRYPTO)
    cv_crypto_err_t ret = CV_CRYPTO_ERR_SLIP39_INVALID;
    uint8_t id_ent[16];
    uint8_t ems[32];
    uint8_t digest_share[32];
    uint8_t rand_shares[CV_SLIP39_MAX_SHARES][32];
    uint8_t out_share[32];

    memset(ems, 0, sizeof(ems));
    memset(digest_share, 0, sizeof(digest_share));
    memset(rand_shares, 0, sizeof(rand_shares));
    memset(out_share, 0, sizeof(out_share));

    /* Generate 15-bit random identifier from all 3 hardware TRNGs */
    if (cv_generate_conditioned_entropy(trng_hal, NULL, 0U, id_ent, sizeof(id_ent)) != CV_CRYPTO_OK) {
        ret = CV_CRYPTO_ERR_TRNG_FAIL;
        goto cleanup;
    }
    uint16_t identifier = (uint16_t)((((uint32_t)id_ent[0] << 8) | (uint32_t)id_ent[1]) & 0x7FFFU);
    uint8_t iter_exp = 0U; /* 10,000 PBKDF2-SHA256 iterations total across 4 Feistel rounds */

    /* 1. Encrypt master secret with 4-round SLIP-0039 Feistel cipher */
    if (!slip39_crypt_master_secret(true, master_secret, secret_len,
                                    passphrase ? passphrase : "",
                                    iter_exp, identifier, ems)) {
        ret = CV_CRYPTO_ERR_KDF_FAIL;
        goto cleanup;
    }

    if (threshold == 1U) {
        for (uint8_t i = 0U; i < share_count; i++) {
            if (!slip39_encode_share_words(identifier, iter_exp, i, threshold,
                                           ems, secret_len,
                                           shares_out[i], CV_SLIP39_MAX_MNEMONIC_LEN)) {
                goto cleanup;
            }
        }
        ret = CV_CRYPTO_OK;
        goto cleanup;
    }

    /* 2. Build SLIP-0039 digest share at x=254: HMAC-SHA256(R, ems)[0..3] || R */
    if (cv_generate_conditioned_entropy(trng_hal, NULL, 0U, digest_share, secret_len) != CV_CRYPTO_OK) {
        ret = CV_CRYPTO_ERR_TRNG_FAIL;
        goto cleanup;
    }
    if (!slip39_compute_digest(digest_share + CV_SLIP39_DIGEST_LEN,
                               secret_len - CV_SLIP39_DIGEST_LEN,
                               ems, secret_len, digest_share)) {
        goto cleanup;
    }

    /* 3. Generate (threshold - 2) random shares at indices 0 .. threshold-3 */
    uint8_t base_indices[CV_SLIP39_MAX_SHARES + 2U];
    const uint8_t *base_ptrs[CV_SLIP39_MAX_SHARES + 2U];
    uint8_t m = 0U;

    for (uint8_t i = 0U; i < (uint8_t)(threshold - 2U); i++) {
        if (cv_generate_conditioned_entropy(trng_hal, NULL, 0U, rand_shares[i], secret_len) != CV_CRYPTO_OK) {
            ret = CV_CRYPTO_ERR_TRNG_FAIL;
            goto cleanup;
        }
        base_indices[m] = i;
        base_ptrs[m]    = rand_shares[i];
        m++;
        if (!slip39_encode_share_words(identifier, iter_exp, i, threshold,
                                       rand_shares[i], secret_len,
                                       shares_out[i], CV_SLIP39_MAX_MNEMONIC_LEN)) {
            goto cleanup;
        }
    }

    base_indices[m] = CV_SLIP39_DIGEST_INDEX;
    base_ptrs[m]    = digest_share;
    m++;
    base_indices[m] = CV_SLIP39_SECRET_INDEX;
    base_ptrs[m]    = ems;
    m++;

    /* 4. Interpolate remaining shares (threshold-2 .. share_count-1) via trezor-crypto shamir_interpolate */
    for (uint8_t i = (uint8_t)(threshold - 2U); i < share_count; i++) {
        if (!shamir_interpolate(out_share, i, base_indices, base_ptrs, m, secret_len)) {
            goto cleanup;
        }
        if (!slip39_encode_share_words(identifier, iter_exp, i, threshold,
                                       out_share, secret_len,
                                       shares_out[i], CV_SLIP39_MAX_MNEMONIC_LEN)) {
            goto cleanup;
        }
    }

    ret = CV_CRYPTO_OK;

cleanup:
    cv_secure_zeroize(id_ent, sizeof(id_ent));
    cv_secure_zeroize(ems, sizeof(ems));
    cv_secure_zeroize(digest_share, sizeof(digest_share));
    cv_secure_zeroize(rand_shares, sizeof(rand_shares));
    cv_secure_zeroize(out_share, sizeof(out_share));
    return ret;
#else
    (void)passphrase;
    return CV_CRYPTO_ERR_UNSUPPORTED;
#endif
}

cv_crypto_err_t cv_slip39_combine(
    const char *const *shares,
    size_t share_count,
    const char *passphrase,
    uint8_t *secret_out,
    size_t secret_max_len,
    size_t *secret_len_out)
{
    if (shares == NULL || secret_out == NULL || secret_len_out == NULL ||
        share_count == 0U || share_count > CV_SLIP39_MAX_SHARES) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

#if defined(CV_USE_TREZOR_CRYPTO)
    cv_crypto_err_t ret = CV_CRYPTO_ERR_SLIP39_INVALID;
    cv_slip39_parsed_share_t parsed[CV_SLIP39_MAX_SHARES];
    uint8_t indices[CV_SLIP39_MAX_SHARES];
    const uint8_t *ptrs[CV_SLIP39_MAX_SHARES];
    uint8_t ems[32];
    uint8_t digest_share[32];
    uint8_t expected_digest[CV_SLIP39_DIGEST_LEN];

    memset(parsed, 0, sizeof(parsed));
    memset(ems, 0, sizeof(ems));
    memset(digest_share, 0, sizeof(digest_share));

    for (size_t i = 0U; i < share_count; i++) {
        if (!slip39_decode_share_words(shares[i], &parsed[i])) {
            goto cleanup;
        }
        if (i > 0U) {
            if (parsed[i].identifier != parsed[0].identifier ||
                parsed[i].iter_exp != parsed[0].iter_exp ||
                parsed[i].member_threshold != parsed[0].member_threshold ||
                parsed[i].val_len != parsed[0].val_len) {
                goto cleanup;
            }
            for (size_t j = 0U; j < i; j++) {
                if (parsed[i].member_idx == parsed[j].member_idx) {
                    goto cleanup; /* Duplicate share index */
                }
            }
        }
        indices[i] = parsed[i].member_idx;
        ptrs[i]    = parsed[i].value;
    }

    size_t slen = parsed[0].val_len;
    if (share_count < parsed[0].member_threshold || secret_max_len < slen) {
        goto cleanup;
    }

    if (parsed[0].member_threshold == 1U) {
        memcpy(ems, parsed[0].value, slen);
    } else {
        /* Interpolate both encrypted master secret (x=255) and digest share (x=254) */
        if (!shamir_interpolate(ems, CV_SLIP39_SECRET_INDEX,
                                indices, ptrs, (uint8_t)share_count, slen) ||
            !shamir_interpolate(digest_share, CV_SLIP39_DIGEST_INDEX,
                                indices, ptrs, (uint8_t)share_count, slen)) {
            goto cleanup;
        }
        /* Constant-time verification of SLIP-0039 HMAC-SHA256 digest share */
        if (!slip39_compute_digest(digest_share + CV_SLIP39_DIGEST_LEN,
                                   slen - CV_SLIP39_DIGEST_LEN,
                                   ems, slen, expected_digest) ||
            cv_ct_memcmp(expected_digest, digest_share, CV_SLIP39_DIGEST_LEN) != 0) {
            goto cleanup;
        }
    }

    /* Decrypt 4-round SLIP-0039 Feistel network to recover master secret */
    if (!slip39_crypt_master_secret(false, ems, slen,
                                    passphrase ? passphrase : "",
                                    parsed[0].iter_exp, parsed[0].identifier,
                                    secret_out)) {
        cv_secure_zeroize(secret_out, slen);
        goto cleanup;
    }

    *secret_len_out = slen;
    ret = CV_CRYPTO_OK;

cleanup:
    cv_secure_zeroize(parsed, sizeof(parsed));
    cv_secure_zeroize(ems, sizeof(ems));
    cv_secure_zeroize(digest_share, sizeof(digest_share));
    cv_secure_zeroize(expected_digest, sizeof(expected_digest));
    return ret;
#else
    (void)passphrase;
    return CV_CRYPTO_ERR_UNSUPPORTED;
#endif
}

/* =========================================================================
 * SLIP-0010 Ed25519 & BIP-32 secp256k1 HD Key Derivation
 * ========================================================================= */
static cv_crypto_err_t slip0010_ed25519_derive(
    const uint8_t seed[CV_BIP39_SEED_LEN],
    const uint32_t *path,
    size_t path_len,
    cv_hd_key_t *key_out)
{
    static const uint8_t master_key[] = "ed25519 seed";
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    if (md_info == NULL) {
        return CV_CRYPTO_ERR_DERIVE_FAIL;
    }

    uint8_t I[64];
    uint8_t data[1U + CV_PRIVKEY_LEN + 4U];
    cv_crypto_err_t ret = CV_CRYPTO_ERR_DERIVE_FAIL;

    if (mbedtls_md_hmac(md_info, master_key, sizeof(master_key) - 1U,
                        seed, CV_BIP39_SEED_LEN, I) != 0) {
        goto cleanup;
    }

    memcpy(key_out->privkey, I, CV_PRIVKEY_LEN);
    memcpy(key_out->chain_code, I + CV_PRIVKEY_LEN, CV_CHAINCODE_LEN);
    key_out->curve = CV_CURVE_ED25519;
    key_out->depth = 0U;

    for (size_t i = 0; i < path_len; i++) {
        if ((path[i] & CV_BIP32_HARDENED) == 0U) {
            ret = CV_CRYPTO_ERR_INVALID_ARG;
            goto cleanup;
        }
        data[0] = 0x00U;
        memcpy(data + 1U, key_out->privkey, CV_PRIVKEY_LEN);
        data[33] = (uint8_t)((path[i] >> 24) & 0xFFU);
        data[34] = (uint8_t)((path[i] >> 16) & 0xFFU);
        data[35] = (uint8_t)((path[i] >> 8)  & 0xFFU);
        data[36] = (uint8_t)(path[i]         & 0xFFU);

        if (mbedtls_md_hmac(md_info, key_out->chain_code, CV_CHAINCODE_LEN,
                            data, sizeof(data), I) != 0) {
            goto cleanup;
        }
        memcpy(key_out->privkey, I, CV_PRIVKEY_LEN);
        memcpy(key_out->chain_code, I + CV_PRIVKEY_LEN, CV_CHAINCODE_LEN);
        key_out->depth++;
    }

    ret = CV_CRYPTO_OK;

cleanup:
    cv_secure_zeroize(I, sizeof(I));
    cv_secure_zeroize(data, sizeof(data));
    if (ret != CV_CRYPTO_OK) {
        cv_hd_key_zeroize(key_out);
    }
    return ret;
}

/* =========================================================================
 * Cardano: BIP32-Ed25519 (Khovratovich and Law), master key as in CIP-3 annex
 * "Ledger", because the vault keeps the BIP-39 seed and not the words' entropy.
 * ========================================================================= */
static void add_le(uint8_t out[32], const uint8_t *z, size_t n, unsigned shift)
{
    unsigned carry = 0U, low = 0U;
    for (size_t i = 0U; i < 32U; i++) {
        unsigned v = (i < n) ? z[i] : 0U;
        unsigned t = out[i] + (((v << shift) | low) & 0xFFU) + carry;
        low = (shift == 0U) ? 0U : (v >> (8U - shift));
        out[i] = (uint8_t)t;
        carry = t >> 8;
    }
}
static cv_crypto_err_t cardano_children(cv_hd_key_t *k, const uint32_t *path, size_t n)
{
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    uint8_t d[69], z[64], c[64];
    cv_crypto_err_t ret = CV_CRYPTO_ERR_DERIVE_FAIL;
    for (size_t i = 0U; i < n; i++) {
        bool hard = (path[i] & CV_BIP32_HARDENED) != 0U;
        size_t len = hard ? 69U : 37U;
        if (hard) { memcpy(d + 1, k->privkey, 32U); memcpy(d + 33, k->right, 32U); }
        else if (crypto_scalarmult_ed25519_base_noclamp(d + 1, k->privkey) != 0) { goto cleanup; }
        for (unsigned b = 0U; b < 4U; b++) { d[len - 4U + b] = (uint8_t)(path[i] >> (8U * b)); }
        d[0] = hard ? 0U : 2U;
        if (mbedtls_md_hmac(md, k->chain_code, 32U, d, len, z) != 0) { goto cleanup; }
        d[0]++;
        if (mbedtls_md_hmac(md, k->chain_code, 32U, d, len, c) != 0) { goto cleanup; }
        add_le(k->privkey, z, 28U, 3U);
        add_le(k->right, z + 32, 32U, 0U);
        memcpy(k->chain_code, c + 32, 32U);
        k->depth++;
    }
    ret = CV_CRYPTO_OK;
cleanup:
    cv_secure_zeroize(d, sizeof(d)); cv_secure_zeroize(z, sizeof(z)); cv_secure_zeroize(c, sizeof(c));
    return ret;
}
static cv_crypto_err_t cardano_derive(const uint8_t seed[CV_BIP39_SEED_LEN], const uint32_t *path, size_t n, cv_hd_key_t *k)
{
    static const uint8_t name[] = "ed25519 seed";
    uint8_t d[65], I[64];
    d[0] = 1U;
    memcpy(d + 1, seed, 64U);
    bool ok = mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), name, 12U, d, 65U, k->chain_code) == 0;
    memcpy(I, seed, 64U);
    do { memcpy(d, I, 64U); ok = ok && mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA512), name, 12U, d, 64U, I) == 0; } while (ok && (I[31] & 0x20U) != 0U);
    I[0] &= 0xF8U; I[31] = (uint8_t)((I[31] & 0x7FU) | 0x40U);
    memcpy(k->privkey, I, 32U);
    memcpy(k->right, I + 32, 32U);
    k->curve = CV_CURVE_CARDANO;
    cv_crypto_err_t ret = ok ? cardano_children(k, path, n) : CV_CRYPTO_ERR_DERIVE_FAIL;
    cv_secure_zeroize(d, sizeof(d)); cv_secure_zeroize(I, sizeof(I));
    if (ret != CV_CRYPTO_OK) { cv_hd_key_zeroize(k); }
    return ret;
}

#if defined(CV_USE_SECP256K1)
/* A context blinded with fresh randomness, against power and timing leaks. */
secp256k1_context *cv_secp256k1_context(void)
{
    uint8_t blind[32];
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    if (ctx != NULL &&
        (platform_fill_random(blind, sizeof(blind)) != 0 || secp256k1_context_randomize(ctx, blind) != 1)) {
        secp256k1_context_destroy(ctx);
        ctx = NULL;
    }
    cv_secure_zeroize(blind, sizeof(blind));
    return ctx;
}
#endif

#if !defined(CV_USE_LIBWALLY) && defined(CV_USE_SECP256K1)
static cv_crypto_err_t bip32_children(secp256k1_context *ctx, cv_hd_key_t *key_out, const uint32_t *path, size_t path_len)
{
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    uint8_t I[64];
    uint8_t data[37];
    uint8_t child_key[32];
    secp256k1_pubkey pub;
    cv_crypto_err_t ret = CV_CRYPTO_ERR_DERIVE_FAIL;

    for (size_t i = 0; i < path_len; i++) {
        if ((path[i] & CV_BIP32_HARDENED) != 0U) {
            data[0] = 0x00U;
            memcpy(data + 1U, key_out->privkey, CV_PRIVKEY_LEN);
        } else {
            size_t pub_len = CV_PUBKEY_COMPRESSED_LEN;
            if (secp256k1_ec_pubkey_create(ctx, &pub, key_out->privkey) != 1 ||
                secp256k1_ec_pubkey_serialize(ctx, data, &pub_len, &pub,
                                              SECP256K1_EC_COMPRESSED) != 1 ||
                pub_len != CV_PUBKEY_COMPRESSED_LEN) {
                goto cleanup;
            }
        }
        data[33] = (uint8_t)((path[i] >> 24) & 0xFFU);
        data[34] = (uint8_t)((path[i] >> 16) & 0xFFU);
        data[35] = (uint8_t)((path[i] >> 8)  & 0xFFU);
        data[36] = (uint8_t)(path[i]         & 0xFFU);

        if (mbedtls_md_hmac(md_info, key_out->chain_code, CV_CHAINCODE_LEN,
                            data, sizeof(data), I) != 0) {
            goto cleanup;
        }

        memcpy(child_key, key_out->privkey, CV_PRIVKEY_LEN);
        if (secp256k1_ec_seckey_tweak_add(ctx, child_key, I) != 1) {
            goto cleanup;
        }

        memcpy(key_out->privkey, child_key, CV_PRIVKEY_LEN);
        memcpy(key_out->chain_code, I + CV_PRIVKEY_LEN, CV_CHAINCODE_LEN);
        key_out->depth++;
    }

    ret = CV_CRYPTO_OK;

cleanup:
    cv_secure_zeroize(I, sizeof(I));
    cv_secure_zeroize(data, sizeof(data));
    cv_secure_zeroize(child_key, sizeof(child_key));
    cv_secure_zeroize(&pub, sizeof(pub));
    return ret;
}
cv_crypto_err_t cv_hd_derive_child(const cv_hd_key_t *parent, const uint32_t *path, size_t n, cv_hd_key_t *out)
{
    if (parent == NULL || path == NULL || out == NULL || (parent->curve != CV_CURVE_SECP256K1 && parent->curve != CV_CURVE_CARDANO) ||
        n == 0U || parent->depth + n > CV_MAX_DERIVATION_DEPTH) { return CV_CRYPTO_ERR_INVALID_ARG; }
    *out = *parent;
    if (parent->curve == CV_CURVE_CARDANO) {
        cv_crypto_err_t e = cardano_children(out, path, n);
        if (e != CV_CRYPTO_OK) { cv_hd_key_zeroize(out); }
        return e;
    }
    secp256k1_context *ctx = cv_secp256k1_context();
    cv_crypto_err_t rc = (ctx != NULL) ? bip32_children(ctx, out, path, n) : CV_CRYPTO_ERR_DERIVE_FAIL;
    if (ctx != NULL) { secp256k1_context_destroy(ctx); }
    if (rc != CV_CRYPTO_OK) { cv_hd_key_zeroize(out); }
    return rc;
}

static cv_crypto_err_t bip32_secp256k1_derive(
    const uint8_t seed[CV_BIP39_SEED_LEN],
    const uint32_t *path,
    size_t path_len,
    cv_hd_key_t *key_out)
{
    static const uint8_t master_key[] = "Bitcoin seed";
    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA512);
    if (md_info == NULL) {
        return CV_CRYPTO_ERR_DERIVE_FAIL;
    }

    secp256k1_context *ctx = cv_secp256k1_context();
    if (ctx == NULL) {
        return CV_CRYPTO_ERR_DERIVE_FAIL;
    }

    uint8_t I[64];
    cv_crypto_err_t ret = CV_CRYPTO_ERR_DERIVE_FAIL;

    if (mbedtls_md_hmac(md_info, master_key, sizeof(master_key) - 1U,
                        seed, CV_BIP39_SEED_LEN, I) != 0) {
        goto cleanup;
    }

    if (secp256k1_ec_seckey_verify(ctx, I) != 1) {
        goto cleanup;
    }

    memcpy(key_out->privkey, I, CV_PRIVKEY_LEN);
    memcpy(key_out->chain_code, I + CV_PRIVKEY_LEN, CV_CHAINCODE_LEN);
    key_out->curve = CV_CURVE_SECP256K1;
    key_out->depth = 0U;

    ret = bip32_children(ctx, key_out, path, path_len);

cleanup:
    secp256k1_context_destroy(ctx);
    cv_secure_zeroize(I, sizeof(I));
    if (ret != CV_CRYPTO_OK) {
        cv_hd_key_zeroize(key_out);
    }
    return ret;
}
#endif

cv_crypto_err_t cv_hd_derive_path(
    const uint8_t seed[CV_BIP39_SEED_LEN],
    cv_curve_t curve,
    const uint32_t *path,
    size_t path_len,
    cv_hd_key_t *key_out)
{
    if (seed == NULL || path == NULL || key_out == NULL ||
        path_len == 0U || path_len > CV_MAX_DERIVATION_DEPTH) {
        return CV_CRYPTO_ERR_INVALID_ARG;
    }

    cv_hd_key_zeroize(key_out);

    if (curve == CV_CURVE_ED25519) {
        return slip0010_ed25519_derive(seed, path, path_len, key_out);
    }
    if (curve == CV_CURVE_CARDANO) {
        return cardano_derive(seed, path, path_len, key_out);
    }

    if (curve == CV_CURVE_SECP256K1) {
#if defined(CV_USE_LIBWALLY)
        struct ext_key master;
        struct ext_key derived;
        cv_crypto_err_t ret = CV_CRYPTO_ERR_DERIVE_FAIL;

        if (bip32_key_from_seed(seed, CV_BIP39_SEED_LEN,
                                BIP32_VER_MAIN_PRIVATE, 0, &master) == WALLY_OK &&
            bip32_key_from_parent_path(&master, path, path_len,
                                       BIP32_FLAG_KEY_PRIVATE, &derived) == WALLY_OK) {
            memcpy(key_out->privkey, derived.priv_key + 1U, CV_PRIVKEY_LEN);
            memcpy(key_out->chain_code, derived.chain_code, CV_CHAINCODE_LEN);
            key_out->curve = CV_CURVE_SECP256K1;
            key_out->depth = (uint32_t)path_len;
            ret = CV_CRYPTO_OK;
        }

        cv_secure_zeroize(&master, sizeof(master));
        cv_secure_zeroize(&derived, sizeof(derived));
        if (ret != CV_CRYPTO_OK) {
            cv_hd_key_zeroize(key_out);
        }
        return ret;
#elif defined(CV_USE_SECP256K1)
        return bip32_secp256k1_derive(seed, path, path_len, key_out);
#else
        return CV_CRYPTO_ERR_UNSUPPORTED;
#endif
    }

    return CV_CRYPTO_ERR_INVALID_ARG;
}
