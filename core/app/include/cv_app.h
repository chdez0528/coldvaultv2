/**
 * @file cv_app.h
 * @brief The device application: every screen, the three buttons and the host
 *        protocol. Portable: the simulator and the STM32 build share this file.
 */
#ifndef CV_APP_H
#define CV_APP_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cv_pin_vault.h"

#define CV_IDENTITY_MAX 220U

#define CV_APP_LCD_W 240U
#define CV_APP_LCD_H 240U
#define CV_APP_PROTO 2U

/* Host commands. Replies set bit 15; errors use CV_APP_ERROR. */
#define CV_APP_PING     0x0001U
#define CV_APP_ADDRESS  0x0010U /* u16 coin, u8 show, u8 n, u32 path[n] -> ASCII */
#define CV_APP_ACCOUNT  0x0011U /* u16 coin -> Bitcoin account: public key 33, chain code 32 */
#define CV_APP_IDENTITY 0x0012U /* 32 random bytes -> id 8, key 65, certified 1, certificate 64, signature DER */
#define CV_APP_CERTIFY  0x0013U /* the maker's certificate 64, accepted once */
#define CV_APP_PREV     0x0021U /* u8 flags, u32 vout, bytes: see cv_btc.h */
#define CV_APP_SIGN     0x0020U /* u16 coin, u8 n, u32 path[n], raw tx  -> signature */
#define CV_APP_LOCK     0x0030U
#define CV_APP_CANCEL   0x0031U
#define CV_APP_UPDATE   0x003FU /* ask to restart into the update screen */
#define CV_APP_ERROR    0xFFFFU /* i8 code, ASCII reason */

typedef enum { CV_KEY_LEFT = 0, CV_KEY_RIGHT = 1, CV_KEY_OK = 2 } cv_key_t;

typedef struct {
    const cv_vault_hal_t *vault;
    void (*send_packet)(const uint8_t pkt[64]);
    bool simulated;
    const char *notice;             /* shown on the first screen, or NULL */
    void (*enter_update)(void);     /* restart into the update screen, or NULL */
    int (*identity)(const uint8_t nonce[32], uint8_t out[CV_IDENTITY_MAX], size_t *n);   /* or NULL */
    int (*certify)(const uint8_t certificate[64]);                                      /* or NULL */
} cv_app_platform_t;

bool cv_app_init(const cv_app_platform_t *p);
void cv_app_key(cv_key_t key, bool down);
void cv_app_tick(void);
void cv_app_rx(const uint8_t pkt[64]);
const uint16_t *cv_app_framebuffer(void); /* RGB565 */
bool cv_app_take_dirty(void);
bool cv_app_is_off(void);                 /* switched off: dark, locked, only the on button counts */
bool cv_app_can_sleep(void);              /* nothing secret or pending in RAM */
#endif
