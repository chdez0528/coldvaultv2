#ifndef CV_CHIPS_H
#define CV_CHIPS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* store.c: power-cut safe records. 0 OK, 1 nothing stored, -1 damaged or failed. */
enum { STORE_VAULT, STORE_DEVICE, STORE_RADIO };
int  store_load(int which, void *out, size_t len);
int  store_save(int which, const void *in, size_t len);
int  store_erase(int which);

/* Per-device state, written during factory setup. */
typedef struct {
    uint32_t stage;                  /* 1 keys chosen, 2 SE050 keyed, 3 ATECC keyed, 4 identity made, 5 SE050 refuses plain commands */
    uint32_t pin_object;             /* SE050 object pair of the current wallet */
    uint8_t  scp[3][16];             /* this device's SE050 channel keys: ENC, MAC, DEK */
    uint32_t certified;
    uint8_t  cert[64];               /* the maker's signature over this device's identity */
} cv_device_t;

/* se050.c */
int  se050_open(const uint8_t keys[3][16]);   /* encrypted, authenticated channel */
int  se050_require_channel(void);          /* for good: the applet answers nobody without the keys */
int  se050_replace_keys(const uint8_t old[3][16], const uint8_t new_[3][16]);
void se050_sleep(void);                       /* power down until the next command */
int  se050_random(uint8_t *out, size_t len);
int  se050_enroll(uint32_t object, const uint8_t *pin_key, size_t n);
int  se050_derive(uint32_t object, const uint8_t *pin_key, size_t n, uint8_t out[32]); /* 1 = PIN refused */
/* The wallet's encrypted seed, in a file of its own. Written once, read only with the PIN. */
int  se050_box_put(uint32_t object, const uint8_t *in, size_t len);                    /* len: multiple of 16, up to 128 */
int  se050_box_get(uint32_t object, const uint8_t *pin_key, size_t n, uint8_t *out, size_t len);
int  se050_used(uint32_t object);             /* 1 if this number was ever given to a PIN, 0 if not, -1 no answer */
int  se050_forget(uint32_t object);           /* erases the secret and the box */
/* The device's identity: a P-256 key made inside the SE050 that nobody can read or replace. */
int  se050_identity_make(void);               /* does nothing if it exists */
int  se050_identity_public(uint8_t out[65]);
int  se050_identity_sign(const uint8_t hash[32], uint8_t *der, size_t *n);
extern const uint8_t se050_factory_keys[3][16];

/* atecc.c */
int  atecc_state(bool *config_locked, bool *data_locked);
int  atecc_setup(const uint8_t key[32]);      /* permanent: writes and locks the chip */
int  atecc_check_setup(void);
int  atecc_random(uint8_t *out, size_t len);
int  atecc_mac(const uint8_t in[32], uint8_t out[32]);
int  atecc_counter(bool increment, uint32_t *value);
#endif
