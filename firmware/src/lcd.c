#include "cv_board.h"
#include "cv_hal.h"

/* 5x7 column font, ' '..'Z' */
static const uint8_t F[59][5] = {
{0,0,0,0,0},{0,0,0x5F,0,0},{0,7,0,7,0},{0x14,0x7F,0x14,0x7F,0x14},{0x24,0x2A,0x7F,0x2A,0x12},{0x23,0x13,8,0x64,0x62},{0x36,0x49,0x55,0x22,0x50},{0,5,3,0,0},
{0,0x1C,0x22,0x41,0},{0,0x41,0x22,0x1C,0},{0x14,8,0x3E,8,0x14},{8,8,0x3E,8,8},{0,0x50,0x30,0,0},{8,8,8,8,8},{0,0x60,0x60,0,0},{0x20,0x10,8,4,2},
{0x3E,0x51,0x49,0x45,0x3E},{0,0x42,0x7F,0x40,0},{0x42,0x61,0x51,0x49,0x46},{0x21,0x41,0x45,0x4B,0x31},{0x18,0x14,0x12,0x7F,0x10},{0x27,0x45,0x45,0x45,0x39},{0x3C,0x4A,0x49,0x49,0x30},{1,0x71,9,5,3},
{0x36,0x49,0x49,0x49,0x36},{6,0x49,0x49,0x29,0x1E},{0,0x36,0x36,0,0},{0,0x56,0x36,0,0},{8,0x14,0x22,0x41,0},{0x14,0x14,0x14,0x14,0x14},{0,0x41,0x22,0x14,8},{2,1,0x51,9,6},
{0x32,0x49,0x79,0x41,0x3E},{0x7E,0x11,0x11,0x11,0x7E},{0x7F,0x49,0x49,0x49,0x36},{0x3E,0x41,0x41,0x41,0x22},{0x7F,0x41,0x41,0x22,0x1C},{0x7F,0x49,0x49,0x49,0x41},{0x7F,9,9,9,1},{0x3E,0x41,0x49,0x49,0x7A},
{0x7F,8,8,8,0x7F},{0,0x41,0x7F,0x41,0},{0x20,0x40,0x41,0x3F,1},{0x7F,8,0x14,0x22,0x41},{0x7F,0x40,0x40,0x40,0x40},{0x7F,2,0x0C,2,0x7F},{0x7F,4,8,0x10,0x7F},{0x3E,0x41,0x41,0x41,0x3E},
{0x7F,9,9,9,6},{0x3E,0x41,0x51,0x21,0x5E},{0x7F,9,0x19,0x29,0x46},{0x46,0x49,0x49,0x49,0x31},{1,1,0x7F,1,1},{0x3F,0x40,0x40,0x40,0x3F},{0x1F,0x20,0x40,0x20,0x1F},{0x3F,0x40,0x38,0x40,0x3F},
{0x63,0x14,8,0x14,0x63},{7,8,0x70,8,7},{0x61,0x51,0x49,0x45,0x43}};

static void tx(uint8_t b)
{
    while ((SPI1->SR & SPI_SR_TXP) == 0U) { }
    *(volatile uint8_t *)&SPI1->TXDR = b;
}
static void flush(void) { while ((SPI1->SR & SPI_SR_TXC) == 0U) { } }
static void cmd(uint8_t c, const uint8_t *d, size_t n)
{
    pin_write(GPIOA, 6U, false); pin_write(GPIOA, 4U, false);
    tx(c); flush();
    pin_write(GPIOA, 6U, true);
    for (size_t i = 0U; i < n; i++) { tx(d[i]); }
    if (n != 0U) { flush(); }
    pin_write(GPIOA, 4U, true);
}
static void window(unsigned x, unsigned y, unsigned w, unsigned h)
{
    const uint8_t cx[4] = { 0U, (uint8_t)x, 0U, (uint8_t)(x + w - 1U) };
    const uint8_t cy[4] = { 0U, (uint8_t)y, 0U, (uint8_t)(y + h - 1U) };
    cmd(0x2AU, cx, 4U); cmd(0x2BU, cy, 4U);
    pin_write(GPIOA, 6U, false); pin_write(GPIOA, 4U, false);
    tx(0x2CU); flush();
    pin_write(GPIOA, 6U, true);
}
static void px(uint16_t c) { tx((uint8_t)(c >> 8)); tx((uint8_t)c); }

void lcd_init(void)
{
    pin_write(GPIOA, 4U, true); pin_write(GPIOB, 1U, true);
    pin_mode(GPIOA, 4U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOA, 6U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOB, 1U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOA, 5U, PIN_AF, 5U, false, 0U);
    pin_mode(GPIOA, 7U, PIN_AF, 5U, false, 0U);
    RCC->CCIPR1 = (RCC->CCIPR1 & ~RCC_CCIPR1_SPI1SEL) | RCC_CCIPR1_SPI1SEL_1; /* HSI16 */
    RCC->APB2ENR |= RCC_APB2ENR_SPI1EN; (void)RCC->APB2ENR;
    SPI1->CR1 = SPI_CR1_SSI;
    SPI1->CFG1 = 7U;                                   /* 8-bit, 16 MHz / 2 */
    SPI1->CFG2 = SPI_CFG2_SSM | SPI_CFG2_COMM_0 | SPI_CFG2_MASTER;
    SPI1->CR2 = 0U;
    SPI1->CR1 |= SPI_CR1_SPE;
    SPI1->CR1 |= SPI_CR1_CSTART;

    pin_write(GPIOB, 1U, false); sys_delay_ms(10U);
    pin_write(GPIOB, 1U, true);  sys_delay_ms(120U);
    cmd(0x11U, NULL, 0U); sys_delay_ms(120U);
    const uint8_t fmt = 0x55U, mad = 0x00U;
    cmd(0x3AU, &fmt, 1U); cmd(0x36U, &mad, 1U); cmd(0x21U, NULL, 0U);
    lcd_fill(0U);
    cmd(0x29U, NULL, 0U);
    pin_write(GPIOB, 0U, true);
}
void lcd_fill(uint16_t c)
{
    window(0U, 0U, CV_DISP_WIDTH, CV_DISP_HEIGHT);
    for (uint32_t i = 0U; i < CV_DISP_WIDTH * CV_DISP_HEIGHT; i++) { px(c); }
    flush(); pin_write(GPIOA, 4U, true);
}
void lcd_text(unsigned x, unsigned y, unsigned k, const char *s, uint16_t fg, uint16_t bg)
{
    for (; *s != '\0' && x + 6U * k <= CV_DISP_WIDTH && y + 8U * k <= CV_DISP_HEIGHT; s++, x += 6U * k) {
        unsigned ch = (unsigned char)*s;
        if (ch >= 'a' && ch <= 'z') { ch -= 32U; }
        if (ch < ' ' || ch > 'Z') { ch = '?'; }
        window(x, y, 6U * k, 8U * k);
        for (unsigned r = 0U; r < 8U * k; r++) {
            for (unsigned c = 0U; c < 6U * k; c++) {
                unsigned col = c / k;
                px((col < 5U && ((F[ch - ' '][col] >> (r / k)) & 1U)) ? fg : bg);
            }
        }
        flush(); pin_write(GPIOA, 4U, true);
    }
}
