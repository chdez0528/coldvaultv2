/* Bitcoin and the coins that work like it. */
#ifndef CV_BTC_H
#define CV_BTC_H
#include "cv_coin_registry.h"

#define CV_BTC_MAX_INPUTS 20U
#define CV_BTC_SIG_LEN    97U           /* per input: public key 33, signature 64 */
#define CV_BTC_MAX_INDEX  100000U       /* change further out could never be found again */

/*
 * A SegWit signature commits only to its own input's amount, so a lying computer
 * could understate the others and burn the difference as fee. The device
 * therefore takes amounts only from the previous transactions themselves, whose
 * hash is the input's txid. They arrive here first, without witness data.
 */
#define CV_BTC_PREV_START 1U            /* data continues a new transaction, vout is wanted */
#define CV_BTC_PREV_END   2U
#define CV_BTC_PREV_CLEAR 4U            /* forget earlier ones first */
bool cv_btc_prev(uint8_t flags, uint32_t vout, const uint8_t *data, size_t len);

/* Public account data, so the app can find addresses: key 33, chain code 32. */
#define CV_BTC_ACCOUNT_LEN 65U
cv_coin_err_t cv_btc_account(const cv_hd_key_t *account, uint8_t out[CV_BTC_ACCOUNT_LEN]);

extern const cv_coin_adapter_t cv_btc_adapter, cv_btc_test_adapter, cv_ltc_adapter, cv_doge_adapter, cv_bch_adapter;

/* shared encoders, cv_coin_registry.c */
bool cv_segwit_encode(const char *hrp, uint8_t version, const uint8_t *prog, size_t n, char *out, size_t max);
bool cv_base58_encode(const uint8_t *in, size_t n, char *out, size_t max);
#endif
