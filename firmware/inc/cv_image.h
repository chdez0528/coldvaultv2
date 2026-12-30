#ifndef CV_IMAGE_H
#define CV_IMAGE_H
#include <stdint.h>
#include <stddef.h>
/* All fields little-endian. The signature covers the first 960 bytes. */
typedef struct {
    uint32_t magic, header_size, hardware;
    uint32_t version;                /* major<<16 | minor<<8 | patch */
    uint32_t floor;                  /* after installing, refuse anything older */
    uint32_t size;                   /* code bytes after the header, multiple of 16 */
    uint8_t  sha256[32];
    uint8_t  reserved[904];
    uint8_t  signature[64];
} cv_image_header_t;
_Static_assert(sizeof(cv_image_header_t) == 1024U, "image header");

extern const uint8_t cv_release_key[32];
/* CV_FI_TRUE only if everything checks out. Each is meant to be called twice. */
uint32_t image_header_ok(const cv_image_header_t *h, uint32_t floor);
uint32_t image_ok(uint32_t base, uint32_t floor);
#endif
