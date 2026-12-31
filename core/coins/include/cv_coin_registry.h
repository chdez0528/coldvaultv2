/**
 * @file cv_coin_registry.h
 * @brief Extensible multi-coin adapter registry and clear-signing transaction
 *        summary model for ColdVault's 240x240 ST7789 display.
 *
 * Adding a new coin:
 *   Implement a cv_coin_adapter_t struct (parse_tx, derive_address, sign_tx)
 *   and register it with cv_coin_register() during boot. No changes to the
 *   core FSM or USB/BLE framing layer are required.
 */

#ifndef CV_COIN_REGISTRY_H
#define CV_COIN_REGISTRY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cv_entropy_bip39.h"

#ifdef __cplusplus
extern "C" {
#endif

#define CV_COIN_MAX_ADAPTERS        (32U)
#define CV_CLEAR_MAX_TEXT           (112U)
#define CV_CLEAR_MAX_EXTRA_LINES    (4U)
#define CV_MAX_SIG_LEN              (1940U) /* 20 Bitcoin inputs */

/** Bitmask of on-device clear-signing risk warnings shown on ST7789. */
typedef enum {
    CV_WARN_NONE                = 0x0000U,
    CV_WARN_HIGH_FEE            = 0x0001U, /**< Fee exceeds safety ratio / threshold */
    CV_WARN_UNKNOWN_CONTRACT    = 0x0002U, /**< Unrecognized smart contract / program */
    CV_WARN_BLIND_SIGN_BLOCKED  = 0x0004U, /**< Cannot clear-sign; signing refused */
    CV_WARN_CHANGE_MISMATCH     = 0x0008U, /**< Change output not verified to own wallet */
    CV_WARN_UNLIMITED_APPROVAL  = 0x0010U  /**< ERC-20 MAX_UINT256 allowance detected */
} cv_clear_sign_warn_t;

typedef enum {
    CV_COIN_OK = 0,
    CV_COIN_ERR_INVALID_ARG = -1,
    CV_COIN_ERR_REGISTRY_FULL = -2,
    CV_COIN_ERR_NOT_FOUND = -3,
    CV_COIN_ERR_PARSE_FAIL = -4,
    CV_COIN_ERR_BLIND_SIGN_REFUSED = -5,
    CV_COIN_ERR_SIGN_FAIL = -6
} cv_coin_err_t;

/**
 * @brief Unified clear-signing summary rendered page-by-page on the 240x240 ST7789.
 *        Every field MUST be scrolled through by the user before SW3 hold-to-sign
 *        is enabled by the FSM.
 */
typedef struct {
    char     network[40];                             /**< e.g. "Bitcoin SegWit", "Ethereum", "Solana" */
    char     token_symbol[16];                        /**< e.g. "BTC", "ETH", "USDC", "SOL" */
    char     recipient[CV_CLEAR_MAX_TEXT];            /**< Checksummed / Bech32 / Base58 address */
    char     amount[48];                              /**< Human-readable amount string */
    char     fee[48];                                 /**< Human-readable fee / max gas fee */
    uint32_t warning_flags;                           /**< Bitmask of cv_clear_sign_warn_t */
    uint8_t  extra_line_count;                        /**< Additional protocol-specific fields */
    char     extra_lines[CV_CLEAR_MAX_EXTRA_LINES][CV_CLEAR_MAX_TEXT];
} cv_clear_sign_summary_t;

/**
 * @brief Pluggable coin adapter interface.
 */
typedef struct {
    uint16_t    coin_id;          /**< Internal wire-protocol ID (1=BTC, 2=ETH, 3=SOL, ...) */
    uint32_t    slip44_coin_type; /**< SLIP-0044 coin type (0=BTC, 60=ETH, 501=SOL) */
    cv_curve_t  curve;            /**< Elliptic curve for HD derivation & signing */
    const char *symbol;           /**< Short ticker ("BTC", "ETH", "SOL") */
    const char *name;             /**< Display name ("Bitcoin", "Ethereum", "Solana") */

    /**
     * Parse raw unsigned transaction bytes into a verified clear-signing summary.
     * Must fail or set CV_WARN_BLIND_SIGN_BLOCKED if critical fields cannot be parsed.
     */
    cv_coin_err_t (*parse_tx)(
        const uint8_t *raw_tx,
        size_t raw_tx_len,
        cv_clear_sign_summary_t *summary_out);

    /**
     * Derive a displayable receive address for the given HD key.
     */
    cv_coin_err_t (*derive_address)(
        const cv_hd_key_t *hd_key,
        uint32_t address_type,
        char *addr_out,
        size_t addr_max_len);

    /**
     * Sign the already-parsed raw transaction using the ephemeral HD key.
     * Implementation MUST NOT retain or log hd_key->privkey.
     */
    cv_coin_err_t (*sign_tx)(
        const cv_hd_key_t *hd_key,
        const uint8_t *raw_tx,
        size_t raw_tx_len,
        uint8_t *sig_out,
        size_t *sig_len_io);

    /**
     * Set only by coins that need their account key to tell change from payments.
     * Used instead of parse_tx; the path is then exactly m/purpose'/coin'/0'.
     */
    cv_coin_err_t (*parse_keyed)(
        const cv_hd_key_t *account,
        const uint8_t *raw_tx,
        size_t raw_tx_len,
        cv_clear_sign_summary_t *summary_out);
    uint16_t purpose;             /**< with parse_keyed only: 84 or 44 */
} cv_coin_adapter_t;

/* Built-in wire protocol coin IDs */
#define CV_COIN_ID_BTC              (0x0001U)
#define CV_COIN_ID_ETH              (0x0002U)
#define CV_COIN_ID_SOL              (0x0003U)
#define CV_COIN_ID_BTC_TEST         (0x0004U)
#define CV_COIN_ID_XRP              (0x0005U)
#define CV_COIN_ID_LTC              (0x0006U)
#define CV_COIN_ID_XLM              (0x0007U)
#define CV_COIN_ID_TRX              (0x0008U)
#define CV_COIN_ID_SPL              (0x0009U) /* tokens on Solana */
#define CV_COIN_ID_DOGE             (0x000AU)
#define CV_COIN_ID_BCH              (0x000BU)
#define CV_COIN_ID_ATOM             (0x000CU)
#define CV_COIN_ID_NEAR             (0x000DU)
#define CV_COIN_ID_APT              (0x000EU)
#define CV_COIN_ID_ALGO             (0x000FU)
#define CV_COIN_ID_SUI              (0x0010U)
#define CV_COIN_ID_FIL              (0x0011U)
#define CV_COIN_ID_XTZ              (0x0012U)
#define CV_COIN_ID_HBAR             (0x0013U)
#define CV_COIN_ID_DOT              (0x0014U)
#define CV_COIN_ID_TON              (0x0015U)
#define CV_COIN_ID_ADA              (0x0016U)
#define CV_COIN_ID_ZEC              (0x0017U)
#define CV_COIN_ID_KAS              (0x0018U)

/**
 * @brief Initialize the coin registry and register built-in BTC, ETH, and SOL adapters.
 */
cv_coin_err_t cv_coin_registry_init(void);

/**
 * @brief Register an additional coin adapter at runtime.
 */
cv_coin_err_t cv_coin_register(const cv_coin_adapter_t *adapter);

/**
 * @brief Look up a coin adapter by wire-protocol coin_id.
 */
const cv_coin_adapter_t *cv_coin_find_by_id(uint16_t coin_id);

/**
 * @brief Enumerate all registered coin adapters (used by companion .exe discovery RPC).
 */
size_t cv_coin_list(const cv_coin_adapter_t **out_list, size_t max_items);

#ifdef __cplusplus
}
#endif

#endif /* CV_COIN_REGISTRY_H */
