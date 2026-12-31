#include "cv_image.h"
#include <string.h>
#include "cv_entropy_bip39.h"
#include "cv_layout.h"
#include "mbedtls/sha256.h"
#include "slh_dsa.h"
int crypto_sign_ed25519_verify_detached(const unsigned char *sig, const unsigned char *m,
                                        unsigned long long mlen, const unsigned char *pk);

/* 0 if good, like the Ed25519 call. */
static int slh_check(const cv_image_header_t *h)
{
    static const uint8_t ctx[] = SLH_CONTEXT_FIRMWARE;
    return (slh_verify((const uint8_t *)h, IMG_SIGNED, h->slh_signature, SLH_SIG, ctx, sizeof(ctx) - 1U,
                       cv_release_slh_key, &slh_dsa_sha2_128s) == 1) ? 0 : -1;
}
uint32_t image_header_ok(const cv_image_header_t *h, uint32_t floor)
{
    if (h->magic != IMG_MAGIC || h->header_size != IMG_HDR || h->hardware != IMG_HW ||
        h->size < 1024U || h->size > FL_SLOT_SIZE - IMG_HDR || (h->size % 16U) != 0U ||
        h->version < floor || h->floor > h->version) { return CV_FI_FALSE; }
    for (size_t i = 0U; i < sizeof(h->reserved); i++) { if (h->reserved[i] != 0U) { return CV_FI_FALSE; } }
    for (size_t i = 0U; i < sizeof(h->zero); i++) { if (h->zero[i] != 0U) { return CV_FI_FALSE; } }
    volatile int a = crypto_sign_ed25519_verify_detached(h->signature, (const uint8_t *)h, IMG_SIGNED, cv_release_key);
    cv_fi_barrier();
    volatile int b = crypto_sign_ed25519_verify_detached(h->signature, (const uint8_t *)h, IMG_SIGNED, cv_release_key);
    if (a != 0 || b != 0) { return CV_FI_FALSE; }
    volatile int c = slh_check(h);
    cv_fi_barrier();
    volatile int d = slh_check(h);
    if (c != 0 || d != 0 || a != 0 || b != 0) { return CV_FI_FALSE; }
    return CV_FI_TRUE;
}
uint32_t image_ok(uint32_t base, uint32_t floor)
{
    const cv_image_header_t *h = (const cv_image_header_t *)base;
    if (image_header_ok(h, floor) != CV_FI_TRUE) { return CV_FI_FALSE; }
    uint8_t d[32];
    if (mbedtls_sha256((const uint8_t *)(base + IMG_HDR), h->size, d, 0) != 0) { return CV_FI_FALSE; }
    volatile int a = memcmp(d, h->sha256, 32U);
    cv_fi_barrier();
    volatile int b = memcmp(d, h->sha256, 32U);
    if (a != 0 || b != 0) { return CV_FI_FALSE; }
    return CV_FI_TRUE;
}
