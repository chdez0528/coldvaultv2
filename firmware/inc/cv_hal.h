#ifndef CV_HAL_H
#define CV_HAL_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "stm32u5xx.h"

void *memcpy(void *d, const void *s, size_t n);
void *memset(void *d, int c, size_t n);

typedef enum { CV_BTN_SW1 = 1, CV_BTN_SW2 = 2, CV_BTN_SW3 = 4 } cv_btn_t;

/* system.c */
void     sys_init(void);
uint32_t sys_ms(void);
void     sys_delay_ms(uint32_t ms);
void     sys_delay_us(uint32_t us);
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

/* i2c.c: 7-bit addresses, 0 on ACK/success */
void     i2c_init(I2C_TypeDef *i2c);
int      i2c_write(I2C_TypeDef *i2c, uint8_t addr, const uint8_t *d, size_t n);
int      i2c_read(I2C_TypeDef *i2c, uint8_t addr, uint8_t *d, size_t n);

/* atecc.c */
int      atecc_info(uint8_t rev[4]);
int      atecc_config_locked(bool *locked);
int      atecc_random(uint8_t out[32]);

/* lcd.c */
void     lcd_init(void);
void     lcd_fill(uint16_t color);
void     lcd_text(unsigned x, unsigned y, unsigned scale, const char *s, uint16_t fg, uint16_t bg);

#define PIN_IN 0U
#define PIN_OUT 1U
#define PIN_AF 2U
#define PIN_ANALOG 3U
#endif
