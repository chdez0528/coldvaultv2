/**
 * @file cv_entropy_bip39.h
 * @brief Multi-source hardware TRNG conditioning, MIT trezor-crypto BIP-39
 *        (2048-word) & SLIP-39 Shamir Secret Sharing, BIP-39 Passphrase
 *        (Hidden Wallets), BIP-32/44/84/86 & SLIP-0010 HD key derivation,
 *        Keccak-256, and constant-time / fault-injection hardening utilities.
 *
 * Hardware target: PCB_ColdVault (STM32U585 + NXP SE050C1 + Microchip ATECC608B).
 */

#ifndef CV_ENTROPY_BIP39_H
#define CV_ENTROPY_BIP39_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** Supported BIP-39 / SLIP-39 entropy sizes (128-bit or 256-bit). */
#define CV_ENTROPY_128_BYTES        (16U)
#define CV_ENTROPY_256_BYTES        (32U)

/** Maximum BIP-39 mnemonic string length including NUL terminator (24 words). */
#define CV_BIP39_MAX_MNEMONIC_LEN   (256U)

/** BIP-39 derived master seed length (512 bits / 64 bytes). */
#define CV_BIP39_SEED_LEN           (64U)

/** SLIP-39 Shamir Secret Sharing limits (20 words for 128-bit, 33 words for 256-bit). */
#define CV_SLIP39_MAX_SHARES        (16U)
#define CV_SLIP39_MAX_MNEMONIC_LEN  (384U)

/** BIP-32 / SLIP-0010 private key and chain code lengths. */
#define CV_PRIVKEY_LEN              (32U)
#define CV_CHAINCODE_LEN            (32U)
#define CV_PUBKEY_COMPRESSED_LEN    (33U)
#define CV_MAX_DERIVATION_DEPTH     (8U)

/** Hardened child derivation flag (2^31). */
#define CV_BIP32_HARDENED           (0x80000000U)

/** Fault-injection hardened boolean constants (high Hamming distance). */
#define CV_FI_TRUE                  (0xA55A3CC3U)
#define CV_FI_FALSE                 (0x5AA5C33CU)

/** Compiler barrier preventing branch-merging across fault-injection double-checks. */
static inline void cv_fi_barrier(void)
{
    /* Forces the second check to re-read memory; a volatile local does not. */
    __asm__ volatile("" ::: "memory");
}

typedef enum {
    CV_CRYPTO_OK = 0,
    CV_CRYPTO_ERR_INVALID_ARG = -1,
    CV_CRYPTO_ERR_TRNG_FAIL = -2,
    CV_CRYPTO_ERR_HEALTH_CHECK = -3,
    CV_CRYPTO_ERR_BIP39_INVALID = -4,
    CV_CRYPTO_ERR_KDF_FAIL = -5,
    CV_CRYPTO_ERR_DERIVE_FAIL = -6,
    CV_CRYPTO_ERR_UNSUPPORTED = -7,
    CV_CRYPTO_ERR_SLIP39_INVALID = -8
} cv_crypto_err_t;

typedef enum {
    CV_CURVE_SECP256K1 = 0,  /**< Bitcoin, Ethereum, EVM chains */
    CV_CURVE_ED25519   = 1,  /**< Solana (SLIP-0010 hardened-only) */
    CV_CURVE_CARDANO   = 2   /**< BIP32-Ed25519 with the CIP-3 hardware wallet master key */
} cv_curve_t;

/**
 * @brief Hardware TRNG provider callbacks injected by the board/SE drivers.
 */
typedef struct {
    int (*se050_get_random)(uint8_t *out, size_t len);
    int (*atecc_get_random)(uint8_t *out, size_t len);
} cv_trng_hal_t;

/**
 * @brief Ephemeral HD key material. Caller MUST wipe with cv_hd_key_zeroize().
 */
typedef struct {
    cv_curve_t curve;
    uint8_t privkey[CV_PRIVKEY_LEN];
    uint8_t chain_code[CV_CHAINCODE_LEN];
    uint8_t right[32];              /**< second half of a Cardano key, unused elsewhere */
    uint32_t depth;
} cv_hd_key_t;

/**
 * @brief Fill from the MCU hardware RNG. Supplied by the platform (STM32 RNG on
 *        target, libsodium in host tests). There is deliberately no default, so
 *        a build without an RNG fails to link. Returns 0 on success.
 */
int cv_platform_random(uint8_t *out, size_t len);

/**
 * Between two copies of the same check: a wait of random length, so that one
 * glitch aimed at the first cannot be repeated at a known distance for the second.
 */
static inline void cv_fi_delay(void)
{
    uint8_t r[2] = { 0U, 0U };
    (void)cv_platform_random(r, sizeof(r));
    for (volatile uint32_t n = ((uint32_t)r[0] << 4) | (r[1] & 15U); n > 0U; n--) { }
    cv_fi_barrier();
}

/** The entropy behind a valid BIP-39 phrase. Returns its length, 16 or 32, or 0. */
size_t cv_bip39_entropy(const char *mnemonic, uint8_t out[CV_ENTROPY_256_BYTES]);

/** Children of an already derived secp256k1 or Cardano key. Wipe the result. */
cv_crypto_err_t cv_hd_derive_child(const cv_hd_key_t *parent, const uint32_t *path, size_t n, cv_hd_key_t *out);

/** Constant-time / compiler-barrier memory wipe (wraps mbedtls_platform_zeroize). */
void cv_secure_zeroize(void *buf, size_t len);

/** Alias for constant-time memory zeroization (guaranteed to survive -O2). */
void cv_memzero(void *buf, size_t len);

/** Return the BIP-39 English word at index 0..2047, or NULL if out of range. */
const char *cv_bip39_word_at(uint16_t index);

/**
 * @brief Generate a cryptographically unbiased uniform random uint32 in [0, bound)
 *        using rejection sampling over 3-source conditioned hardware TRNG.
 */
bool cv_csprng_uniform(const cv_trng_hal_t *hal, uint32_t bound, uint32_t *out);

/** Constant-time byte array comparison (returns 0 if equal, non-zero otherwise). */
int cv_ct_memcmp(const uint8_t *a, const uint8_t *b, size_t len);

/** Wipe an ephemeral HD key structure from RAM. */
void cv_hd_key_zeroize(cv_hd_key_t *key);

/** Compute Ethereum-standard Keccak-256 (0x01 padding; delegates to trezor-crypto). */
void cv_keccak256(const uint8_t *in, size_t in_len, uint8_t out[32]);

/**
 * @brief Generate conditioned cryptographic entropy by mixing all 3 hardware
 *        TRNG sources (STM32U585 + SE050 + ATECC608B) and optional user entropy.
 */
cv_crypto_err_t cv_generate_conditioned_entropy(
    const cv_trng_hal_t *hal,
    const uint8_t *user_entropy,
    size_t user_len,
    uint8_t *out_entropy,
    size_t out_len);

/**
 * @brief Convert 16- or 32-byte entropy into a BIP-39 12- or 24-word mnemonic
 *        using MIT-licensed trezor-crypto (2048-word English wordlist).
 */
cv_crypto_err_t cv_bip39_generate_mnemonic(
    const uint8_t *entropy,
    size_t entropy_len,
    char *mnemonic_out,
    size_t mnemonic_max_len);

/**
 * @brief Validate a BIP-39 mnemonic's 2048-word membership and SHA-256 checksum.
 */
cv_crypto_err_t cv_bip39_validate_mnemonic(const char *mnemonic);

/**
 * @brief Derive the 512-bit BIP-39 seed from a mnemonic and optional passphrase.
 */
cv_crypto_err_t cv_bip39_mnemonic_to_seed(
    const char *mnemonic,
    const char *passphrase,
    uint8_t seed_out[CV_BIP39_SEED_LEN]);

/**
 * @brief Trezor-style Standard vs. Hidden Wallet (BIP-39 Passphrase) derivation.
 *        Validates the mnemonic first, derives the 64-byte seed, and IMMEDIATELY
 *        zeroizes passphrase_buf in place so the passphrase never lingers in RAM.
 *
 * @param mnemonic         NUL-terminated BIP-39 mnemonic (checksum-verified).
 * @param passphrase_buf   Mutable passphrase buffer (wiped before return); may be NULL if !use_passphrase.
 * @param passphrase_len   Length of passphrase_buf in bytes (0 if standard wallet).
 * @param use_passphrase   false = Standard Wallet (""), true = Hidden Wallet.
 * @param seed_out         64-byte derived wallet seed.
 */
cv_crypto_err_t cv_bip39_derive_wallet_seed(
    const char *mnemonic,
    char *passphrase_buf,
    size_t passphrase_len,
    bool use_passphrase,
    uint8_t seed_out[CV_BIP39_SEED_LEN]);

/**
 * @brief SLIP-39 Shamir Backup: split a 16- or 32-byte master secret into
 *        share_count SLIP-39 mnemonic shares requiring threshold shares to recover.
 *        Uses MIT trezor-crypto shamir_interpolate (GF(256)), 1024-word SLIP-39
 *        wordlist, RS1024 30-bit checksum, HMAC-SHA256 digest share, and 4-round
 *        SLIP-0039 Feistel encryption with optional passphrase.
 *
 * @param trng_hal         3-source hardware TRNG for identifier & random polynomial shares.
 * @param master_secret    16-byte (128-bit) or 32-byte (256-bit) master secret.
 * @param secret_len       16 or 32.
 * @param passphrase       Optional SLIP-39 passphrase (NULL or "" for none).
 * @param threshold        Minimum shares required to recover (1..share_count).
 * @param share_count      Total shares to generate (threshold..CV_SLIP39_MAX_SHARES).
 * @param shares_out       Output array of share_count mnemonic strings.
 */
cv_crypto_err_t cv_slip39_split(
    const cv_trng_hal_t *trng_hal,
    const uint8_t *master_secret,
    size_t secret_len,
    const char *passphrase,
    uint8_t threshold,
    uint8_t share_count,
    char shares_out[][CV_SLIP39_MAX_MNEMONIC_LEN]);

/**
 * @brief SLIP-39 Shamir Recovery: validate RS1024 checksums on all provided
 *        shares, interpolate over GF(256), verify HMAC-SHA256 digest share, and
 *        decrypt the 16- or 32-byte master secret (with optional passphrase).
 *
 * Rejects tampered words, mismatched identifiers/thresholds, duplicate share
 * indices, insufficient share count, or corrupted digest shares.
 */
cv_crypto_err_t cv_slip39_combine(
    const char *const *shares,
    size_t share_count,
    const char *passphrase,
    uint8_t *secret_out,
    size_t secret_max_len,
    size_t *secret_len_out);

/**
 * @brief Derive an HD child private key along a BIP-32/44/84/86 or SLIP-0010 path.
 */
cv_crypto_err_t cv_hd_derive_path(
    const uint8_t seed[CV_BIP39_SEED_LEN],
    cv_curve_t curve,
    const uint32_t *path,
    size_t path_len,
    cv_hd_key_t *key_out);

#if defined(CV_USE_SECP256K1)
struct secp256k1_context_struct;
/** Blinded libsecp256k1 context, or NULL. Free with secp256k1_context_destroy(). */
struct secp256k1_context_struct *cv_secp256k1_context(void);
#endif

#ifdef __cplusplus
}
#endif

#endif /* CV_ENTROPY_BIP39_H */
