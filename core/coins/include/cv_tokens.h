#ifndef CV_TOKENS_H
#define CV_TOKENS_H
#include <stdint.h>
/* Networks that sign like Ethereum. Order matches the first column of cv_tokens. */
typedef struct { uint64_t id; const char *name, *coin; uint64_t high_fee; const char *extra_fee; } cv_evm_net_t;
typedef struct { uint8_t net, decimals, address[20]; char symbol[12]; } cv_token_t;
extern const cv_token_t cv_tokens[];
extern const unsigned cv_token_count;
#endif
