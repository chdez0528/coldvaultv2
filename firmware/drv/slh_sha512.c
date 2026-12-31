/* slhdsa-c mentions SHA-512 for its larger parameter sets. SLH-DSA-SHA2-128s never
 * gets there, and the code would take 7 KB of the bootloader's 64: so it stops here. */
#include "cv_hal.h"
#include "sha2_api.h"
void sha2_512_init(sha2_512_t *s) { (void)s; sys_restart(); }
void sha2_512_update(sha2_512_t *s, const uint8_t *m, size_t n) { (void)s; (void)m; (void)n; sys_restart(); }
