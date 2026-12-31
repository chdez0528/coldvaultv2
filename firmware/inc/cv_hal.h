#ifndef CV_HAL_H
#define CV_HAL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "stm32u5xx.h"

typedef enum { CV_BTN_SW1 = 1, CV_BTN_SW2 = 2, CV_BTN_SW3 = 4 } cv_btn_t;

/* system.c */
void     sys_init(void);
void     sys_clocks(void);           /* 160 MHz; also needed after every stop */
uint32_t sys_ms(void);
uint64_t sys_ms64(void);
void     sys_delay_ms(uint32_t ms);
void     sys_delay_us(uint32_t us);
void     sys_restart(void) __attribute__((noreturn));
void     sys_stop_until_key(bool ignore_usb);   /* deepest sleep that keeps RAM */
void     sys_mpu(void);
void     pin_mode(GPIO_TypeDef *p, unsigned n, unsigned mode, unsigned af, bool od, unsigned pull);
void     pin_write(GPIO_TypeDef *p, unsigned n, bool v);
bool     pin_read(GPIO_TypeDef *p, unsigned n);
void     board_init(void);           /* radio off, SE050 powered, buttons in */
unsigned buttons_read(void);         /* bitmask of cv_btn_t, 1 = pressed */
bool     usb_power_present(void);
unsigned rdp_level(void);            /* 0 open, 1 protected, 2 locked for good */

/* rng.c: 0 on success, fails closed on any seed or clock error */
int      rng_init(void);
int      cv_platform_random(uint8_t *out, size_t len);

/* tamper.c */
const char *tamper_reason(void);         /* why an alarm restarted the device, or NULL; call once */
void     tamper_arm(void);
int      session_key_put(const uint8_t key[32]);   /* registers the chip erases on an alarm */
int      session_key_get(uint8_t key[32]);
void     session_key_drop(void);

/* i2c.c: 7-bit addresses, 0 on success, -1 on no answer or error */
void     i2c_init(I2C_TypeDef *i2c);
int      i2c_write(I2C_TypeDef *i2c, uint8_t addr, const uint8_t *d, size_t n);
int      i2c_read(I2C_TypeDef *i2c, uint8_t addr, uint8_t *d, size_t n);

/* lcd.c */
void     lcd_init(void);
void     lcd_show(const uint16_t *fb);   /* whole 240x240 RGB565 frame */
void     lcd_power(bool on);

/* flash.c: refuses any address outside the range this image may write */
int      flash_erase_page(uint32_t addr);
int      flash_write(uint32_t addr, const void *data, size_t len); /* 16-byte units */
int      flash_seal(void);               /* option bytes, permanent */
bool     flash_is_sealed(void);

/* usb.c */
void     usb_start(void);
void     usb_poll(void);
void     usb_connect(bool on);           /* leave or rejoin the bus */
void     usb_send(const uint8_t pkt[64]);
bool     usb_busy(void);                 /* packets still queued */
bool     usb_active(void);               /* enumerated by a computer */
void     usb_received(const uint8_t pkt[64]);   /* provided by the image */

#define PIN_IN 0U
#define PIN_OUT 1U
#define PIN_AF 2U
#define PIN_ANALOG 3U
#endif
