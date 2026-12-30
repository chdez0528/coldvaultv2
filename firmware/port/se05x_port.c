/* I2C, delays and crypto for NXP's nano package. */
#include "cv_entropy_bip39.h"
#include "cv_hal.h"
#include "mbedtls/aes.h"
#include "mbedtls/cmac.h"
#include "se05x_scp03_crypto.h"
#include "sm_i2c.h"
#include "sm_timer.h"

i2c_error_t axI2CInit(void **c, const char *n) { static int once; (void)n; *c = &once; return I2C_OK; }
void axI2CTerm(void *c, int m) { (void)c; (void)m; }
i2c_error_t axI2CWrite(void *c, unsigned char b, unsigned char a, unsigned char *d, unsigned short n)
{ (void)c; (void)b; return (i2c_write(I2C1, a >> 1, d, n) == 0) ? I2C_OK : I2C_NACK_ON_ADDRESS; }
i2c_error_t axI2CRead(void *c, unsigned char b, unsigned char a, unsigned char *d, unsigned short n)
{ (void)c; (void)b; return (i2c_read(I2C1, a >> 1, d, n) == 0) ? I2C_OK : I2C_NACK_ON_ADDRESS; }
uint32_t sm_initSleep(void) { return 0U; }
void sm_sleep(uint32_t ms) { sys_delay_ms(ms); }
void sm_usleep(uint32_t us) { sys_delay_us(us); }

int hcrypto_get_random(uint8_t *b, size_t n) { return cv_platform_random(b, n); }

static mbedtls_cipher_context_t g_c;    /* never nested by the package */
static bool g_used;
static int done(int rc) { if (g_used) { mbedtls_cipher_free(&g_c); g_used = false; } return (rc == 0) ? 0 : 1; }
void *hcrypto_cmac_setup(uint8_t *k, size_t n)
{
    (void)done(0);
    if (n != 16U) { return NULL; }
    mbedtls_cipher_init(&g_c);
    g_used = true;
    if (mbedtls_cipher_setup(&g_c, mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB)) != 0 ||
        mbedtls_cipher_cmac_starts(&g_c, k, 128U) != 0) { (void)done(1); return NULL; }
    return &g_c;
}
int hcrypto_cmac_init(void *c) { return (c == &g_c && g_used) ? 0 : 1; }
int hcrypto_cmac_update(void *c, uint8_t *d, size_t n)
{ if (c != &g_c || !g_used) { return 1; } int rc = mbedtls_cipher_cmac_update(&g_c, d, n); return (rc == 0) ? 0 : done(rc); }
int hcrypto_cmac_final(void *c, uint8_t *o, size_t *n)
{
    if (c != &g_c || !g_used) { return 1; }
    if (*n < 16U) { return done(1); }
    *n = 16U;
    return done(mbedtls_cipher_cmac_finish(&g_c, o));
}
int hcrypto_cmac_oneshot(uint8_t *k, size_t kn, uint8_t *d, size_t n, uint8_t *o, size_t *on)
{ void *c = hcrypto_cmac_setup(k, kn); return (c == NULL || hcrypto_cmac_update(c, d, n) != 0) ? 1 : hcrypto_cmac_final(c, o, on); }

static int cbc(int mode, uint8_t *k, size_t kn, uint8_t *iv, size_t ivn, const uint8_t *s, uint8_t *d, size_t n)
{
    uint8_t v[16];
    mbedtls_aes_context a;
    if (kn != 16U || ivn != 16U || (n % 16U) != 0U) { return 1; }
    memcpy(v, iv, 16U);
    mbedtls_aes_init(&a);
    int rc = (mode == MBEDTLS_AES_ENCRYPT) ? mbedtls_aes_setkey_enc(&a, k, 128U) : mbedtls_aes_setkey_dec(&a, k, 128U);
    if (rc == 0) { rc = mbedtls_aes_crypt_cbc(&a, mode, n, v, s, d); }
    mbedtls_aes_free(&a);
    cv_secure_zeroize(v, sizeof(v));
    return (rc == 0) ? 0 : 1;
}
int hcrypto_aes_cbc_encrypt(uint8_t *k, size_t kn, uint8_t *iv, size_t ivn, const uint8_t *s, uint8_t *d, size_t n)
{ return cbc(MBEDTLS_AES_ENCRYPT, k, kn, iv, ivn, s, d, n); }
int hcrypto_aes_cbc_decrypt(uint8_t *k, size_t kn, uint8_t *iv, size_t ivn, const uint8_t *s, uint8_t *d, size_t n)
{ return cbc(MBEDTLS_AES_DECRYPT, k, kn, iv, ivn, s, d, n); }
