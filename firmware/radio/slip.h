/* The serial line between the two chips. One frame: type, payload, CRC-16, SLIP-escaped. */
#ifndef CV_SLIP_H
#define CV_SLIP_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define SLIP_MAX   72U                  /* type, up to 64 bytes, CRC, room */
#define SLIP_WIRE  (2U * SLIP_MAX + 2U)
#define LINK_BAUD  230400U

enum {
    L_DATA = 0x01,                      /* both ways: one 64-byte packet */
    L_ON = 0x10, L_OFF = 0x11, L_DROP = 0x12, L_ASK = 0x13,     /* main chip to radio */
    L_READY = 0x20,                     /* radio to main chip: build number 8, state 1 */
    L_STATE = 0x21                      /* state: 0 idle, 1 visible, 2 connected */
};
typedef struct { uint8_t b[SLIP_MAX]; size_t n; bool esc, bad; } slip_t;

static inline uint16_t slip_crc(const uint8_t *d, size_t n)
{
    uint16_t c = 0xFFFFU;
    for (size_t i = 0U; i < n; i++) { c ^= (uint16_t)((uint16_t)d[i] << 8); for (unsigned k = 0U; k < 8U; k++) { c = (uint16_t)((c & 0x8000U) ? ((unsigned)c << 1) ^ 0x1021U : (unsigned)c << 1); } }
    return c;
}
/* Returns the length (type and payload, without CRC) when a good frame is complete, else 0. */
static inline size_t slip_feed(slip_t *s, uint8_t c)
{
    if (c == 0xC0U) {
        size_t n = s->n;
        bool ok = !s->bad && !s->esc && n >= 3U && slip_crc(s->b, n - 2U) == (uint16_t)(((uint16_t)s->b[n - 2U] << 8) | s->b[n - 1U]);
        s->n = 0U; s->esc = s->bad = false;
        return ok ? n - 2U : 0U;
    }
    if (c == 0xDBU) { if (s->esc) { s->bad = true; } s->esc = true; return 0U; }
    if (s->esc) { s->esc = false; if (c == 0xDCU) { c = 0xC0U; } else if (c == 0xDDU) { c = 0xDBU; } else { s->bad = true; } }
    if (s->n == SLIP_MAX) { s->bad = true; } else { s->b[s->n++] = c; }
    return 0U;
}
static inline size_t slip_pack(uint8_t type, const uint8_t *d, size_t n, uint8_t out[SLIP_WIRE])
{
    uint8_t f[SLIP_MAX];
    size_t p = 0U;
    if (n > SLIP_MAX - 3U) { return 0U; }
    f[0] = type;
    for (size_t i = 0U; i < n; i++) { f[1U + i] = d[i]; }
    uint16_t c = slip_crc(f, n + 1U);
    f[n + 1U] = (uint8_t)(c >> 8); f[n + 2U] = (uint8_t)c;
    out[p++] = 0xC0U;
    for (size_t i = 0U; i < n + 3U; i++) {
        if (f[i] == 0xC0U) { out[p++] = 0xDBU; out[p++] = 0xDCU; }
        else if (f[i] == 0xDBU) { out[p++] = 0xDBU; out[p++] = 0xDDU; }
        else { out[p++] = f[i]; }
    }
    out[p++] = 0xC0U;
    return p;
}
#endif
