#ifndef CV_COINS_MORE_H
#define CV_COINS_MORE_H
#include "cv_coin_util.h"
#include "mbedtls/sha256.h"
/* Tokens outside Ethereum-style networks (cv_tokens2.c) */
#define CV_TOKNET_TRON   0U
#define CV_TOKNET_SOLANA 1U
typedef struct { uint8_t net, decimals, id[32]; char symbol[12]; } cv_token2_t;
extern const cv_token2_t cv_tokens2[];
extern const unsigned cv_token2_count;
const cv_token2_t *cv_token_find(unsigned net, const uint8_t *id, size_t n);
bool cv_token_amount(unsigned net, const uint8_t *id, size_t n, const uint8_t amount[32], cv_clear_sign_summary_t *s);
extern const cv_coin_adapter_t cv_xrp_adapter, cv_xlm_adapter, cv_trx_adapter, cv_spl_adapter,
    cv_atom_adapter, cv_near_adapter, cv_apt_adapter, cv_algo_adapter, cv_sui_adapter, cv_fil_adapter, cv_xtz_adapter, cv_hbar_adapter, cv_dot_adapter,
    cv_ton_adapter, cv_ada_adapter, cv_zec_adapter, cv_kas_adapter;
#endif
