#ifndef CV_IMAGE_H
#define CV_IMAGE_H
#include <stdint.h>
#include <stddef.h>
/* All fields little-endian. Two signatures cover the first 960 bytes, and both must
 * be good: Ed25519, and SLH-DSA-SHA2-128s (FIPS 205), which rests on SHA-256 alone
 * and is meant to hold against quantum computers. */
#define SLH_SIG 7856U
#define SLH_CONTEXT_FIRMWARE "ColdVault firmware"
typedef struct {
    uint32_t magic, header_size, hardware;
    uint32_t version;                /* major<<16 | minor<<8 | patch */
    uint32_t floor;                  /* after installing, refuse anything older */
    uint32_t size;                   /* code bytes after the header, multiple of 16 */
    uint8_t  sha256[32];
    uint8_t  reserved[904];
    uint8_t  signature[64];
    uint8_t  slh_signature[SLH_SIG];
    uint8_t  zero[336];
} cv_image_header_t;
_Static_assert(sizeof(cv_image_header_t) == 9216U, "image header");

extern const uint8_t cv_release_key[32];
extern const uint8_t cv_release_slh_key[32];
/* CV_FI_TRUE only if everything checks out. Each is meant to be called twice. */
uint32_t image_header_ok(const cv_image_header_t *h, uint32_t floor);
uint32_t image_ok(uint32_t base, uint32_t floor);
#endif
