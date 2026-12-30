/*
 * Two flash pages per record, used in turn. A record is written into the next
 * blank 256-byte slot; the highest valid sequence number wins. A power cut
 * leaves the previous record in place.
 */
#include "cv_chips.h"
#include "cv_entropy_bip39.h"
#include "cv_hal.h"
#include "cv_layout.h"
#include "mbedtls/sha256.h"

#define SLOT 256U
#define SLOTS (FL_PAGE / SLOT)
#define MAGIC 0x31525643U
typedef struct { uint32_t magic, seq, len, erased; uint8_t check[16]; uint8_t data[SLOT - 32U]; } slot_t;
_Static_assert(sizeof(slot_t) == SLOT, "slot");
static _Alignas(16) slot_t g_buf;

static uint32_t base(int w) { return (w == STORE_VAULT) ? FL_VAULT : ((w == STORE_DEVICE) ? FL_DEVICE : FL_RADIO); }
static const slot_t *at(int w, unsigned i) { return (const slot_t *)(base(w) + (i * SLOT)); }
static bool blank(const slot_t *s)
{
    const uint32_t *p = (const uint32_t *)s;
    for (unsigned i = 0U; i < SLOT / 4U; i++) { if (p[i] != 0xFFFFFFFFU) { return false; } }
    return true;
}
static void digest(const slot_t *s, uint8_t out[32])
{
    mbedtls_sha256_context c;
    mbedtls_sha256_init(&c);
    (void)mbedtls_sha256_starts(&c, 0);
    (void)mbedtls_sha256_update(&c, (const uint8_t *)s, 16U);
    (void)mbedtls_sha256_update(&c, s->data, sizeof(s->data));
    (void)mbedtls_sha256_finish(&c, out);
    mbedtls_sha256_free(&c);
}
/* Newest valid slot, or -1. *dirty tells an empty store from a damaged one. */
static int newest(int w, bool *dirty)
{
    int best = -1;
    uint32_t seq = 0U;
    *dirty = false;
    for (unsigned i = 0U; i < 2U * SLOTS; i++) {
        const slot_t *s = at(w, i);
        if (blank(s)) { continue; }
        *dirty = true;
        uint8_t d[32];
        if (s->magic != MAGIC || s->len > sizeof(s->data)) { continue; }
        digest(s, d);
        if (memcmp(d, s->check, 16U) == 0 && s->seq > seq) { seq = s->seq; best = (int)i; }
    }
    return best;
}
int store_load(int w, void *out, size_t len)
{
    bool dirty;
    int i = newest(w, &dirty);
    if (i < 0) { return dirty ? -1 : 1; }
    if (at(w, (unsigned)i)->len != len) { return -1; }
    memcpy(out, at(w, (unsigned)i)->data, len);
    return 0;
}
int store_save(int w, const void *in, size_t len)
{
    if (len > sizeof(g_buf.data)) { return -1; }
    bool dirty;
    int cur = newest(w, &dirty), rc = -1;
    uint32_t seq = (cur < 0) ? 1U : at(w, (unsigned)cur)->seq + 1U;
    unsigned page = (cur < 0) ? 0U : (unsigned)cur / SLOTS, slot = SLOTS;
    for (unsigned i = 0U; i < SLOTS; i++) { if (blank(at(w, (page * SLOTS) + i))) { slot = i; break; } }
    if (slot == SLOTS) {                               /* full: move to the other page */
        if (cur >= 0) { page ^= 1U; }
        if (flash_erase_page(base(w) + (page * FL_PAGE)) != 0) { return -1; }
        slot = 0U;
    }
    uint8_t d[32];
    memset(&g_buf, 0, sizeof(g_buf));
    g_buf.magic = MAGIC; g_buf.seq = seq; g_buf.len = (uint32_t)len;
    memcpy(g_buf.data, in, len);
    digest(&g_buf, d);
    memcpy(g_buf.check, d, 16U);
    /* A torn write can only spoil this slot. Retry in the next one if it does. */
    for (; slot < SLOTS && rc != 0; slot++) {
        if (blank(at(w, (page * SLOTS) + slot))) { rc = flash_write(base(w) + (page * FL_PAGE) + (slot * SLOT), &g_buf, SLOT); }
    }
    cv_secure_zeroize(&g_buf, sizeof(g_buf));
    return rc;
}
int store_erase(int w)
{
    int a = flash_erase_page(base(w)), b = flash_erase_page(base(w) + FL_PAGE);
    return (a == 0 && b == 0) ? 0 : -1;
}
