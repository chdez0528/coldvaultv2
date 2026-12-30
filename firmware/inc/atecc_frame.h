#ifndef ATECC_FRAME_H
#define ATECC_FRAME_H
#include <stddef.h>
#include <stdint.h>
/* ATECC608B CRC-16: poly 0x8005, data LSB first, sent low byte first. */
static inline uint16_t atecc_crc(const uint8_t *d, size_t n)
{
    uint16_t crc = 0U;
    for (size_t i = 0U; i < n; i++) {
        for (uint8_t m = 1U; m != 0U; m = (uint8_t)(m << 1)) {
            unsigned bit = (d[i] & m) ? 1U : 0U, top = (unsigned)crc >> 15;
            crc = (uint16_t)(crc << 1);
            if (bit != top) { crc ^= 0x8005U; }
        }
    }
    return crc;
}
/* Response = count, payload, CRC. Returns 0 only if count and CRC are right. */
static inline int atecc_check(const uint8_t *r, size_t n)
{
    if (n < 4U || r[0] != n) { return -1; }
    uint16_t c = atecc_crc(r, n - 2U);
    return (r[n - 2U] == (uint8_t)c && r[n - 1U] == (uint8_t)(c >> 8)) ? 0 : -1;
}
#endif
