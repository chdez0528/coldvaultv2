#include "cv_board.h"
#include "cv_hal.h"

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
    /* The controller has 320 lines and the panel shows 240: upside down, those are the last ones. */
    y += ((CV_DISP_MADCTL & 0x80U) != 0U) ? 320U - CV_DISP_HEIGHT : 0U;
    const unsigned y2 = y + h - 1U;
    const uint8_t cy[4] = { (uint8_t)(y >> 8), (uint8_t)y, (uint8_t)(y2 >> 8), (uint8_t)y2 };
    cmd(0x2AU, cx, 4U); cmd(0x2BU, cy, 4U);
    pin_write(GPIOA, 6U, false); pin_write(GPIOA, 4U, false);
    tx(0x2CU); flush();
    pin_write(GPIOA, 6U, true);
}
void lcd_init(void)
{
    pin_write(GPIOA, 4U, true); pin_write(GPIOB, 1U, true);
    pin_mode(GPIOA, 4U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOA, 6U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOB, 1U, PIN_OUT, 0U, false, 0U);
    pin_mode(GPIOA, 5U, PIN_AF, 5U, false, 0U);
    pin_mode(GPIOA, 7U, PIN_AF, 5U, false, 0U);
    RCC->CCIPR1 &= ~RCC_CCIPR1_SPI1SEL;                /* PCLK2, 160 MHz */
    RCC->APB2ENR |= RCC_APB2ENR_SPI1EN; (void)RCC->APB2ENR;
    SPI1->CR1 = SPI_CR1_SSI;
    SPI1->CFG1 = 7U | (2UL << SPI_CFG1_MBR_Pos);       /* 8-bit, 160 / 8 = 20 MHz */
    SPI1->CFG2 = SPI_CFG2_SSM | SPI_CFG2_COMM_0 | SPI_CFG2_MASTER;
    SPI1->CR2 = 0U;
    SPI1->CR1 |= SPI_CR1_SPE;
    SPI1->CR1 |= SPI_CR1_CSTART;

    pin_write(GPIOB, 1U, false); sys_delay_ms(10U);
    pin_write(GPIOB, 1U, true);  sys_delay_ms(120U);
    cmd(0x11U, NULL, 0U); sys_delay_ms(120U);
    const uint8_t fmt = 0x55U, mad = CV_DISP_MADCTL;
    cmd(0x3AU, &fmt, 1U); cmd(0x36U, &mad, 1U); cmd(0x21U, NULL, 0U);
    lcd_show(NULL);
    cmd(0x29U, NULL, 0U);
    pin_write(GPIOB, 0U, true);
}
void lcd_show(const uint16_t *fb)
{
    window(0U, 0U, CV_DISP_WIDTH, CV_DISP_HEIGHT);
    for (uint32_t i = 0U; i < CV_DISP_WIDTH * CV_DISP_HEIGHT; i++) {
        uint16_t c = (fb != NULL) ? fb[i] : 0U;
        tx((uint8_t)(c >> 8)); tx((uint8_t)c);
    }
    flush(); pin_write(GPIOA, 4U, true);
}
void lcd_power(bool on)
{
    if (!on) { pin_write(GPIOB, 0U, false); lcd_show(NULL); }   /* leave nothing in the panel's RAM */
    cmd(on ? 0x11U : 0x28U, NULL, 0U);
    if (on) { sys_delay_ms(120U); cmd(0x29U, NULL, 0U); pin_write(GPIOB, 0U, true); }
    else { cmd(0x10U, NULL, 0U); }
}
