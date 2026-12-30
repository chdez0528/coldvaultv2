#include "cv_hal.h"
#define TMO_MS 25U

void i2c_init(I2C_TypeDef *i2c)
{
    if (i2c == I2C1) {
        RCC->CCIPR1 = (RCC->CCIPR1 & ~RCC_CCIPR1_I2C1SEL) | RCC_CCIPR1_I2C1SEL_1; /* HSI16 */
        RCC->APB1ENR1 |= RCC_APB1ENR1_I2C1EN;
        pin_mode(GPIOB, 6U, PIN_AF, 4U, true, 0U);
        pin_mode(GPIOB, 7U, PIN_AF, 4U, true, 0U);
    } else {
        RCC->CCIPR1 = (RCC->CCIPR1 & ~RCC_CCIPR1_I2C2SEL) | RCC_CCIPR1_I2C2SEL_1;
        RCC->APB1ENR1 |= RCC_APB1ENR1_I2C2EN;
        pin_mode(GPIOB, 13U, PIN_AF, 4U, true, 0U);
        pin_mode(GPIOB, 14U, PIN_AF, 4U, true, 0U);
    }
    (void)RCC->APB1ENR1;
    i2c->CR1 = 0U;
    i2c->TIMINGR = 0x30420F13U;                        /* 100 kHz from 16 MHz */
    i2c->CR1 = I2C_CR1_PE;
}

static int wait_flag(I2C_TypeDef *i2c, uint32_t flag)
{
    uint32_t t = sys_ms();
    while ((i2c->ISR & flag) == 0U) {
        if ((i2c->ISR & (I2C_ISR_NACKF | I2C_ISR_BERR | I2C_ISR_ARLO)) != 0U || sys_ms() - t > TMO_MS) {
            return -1;
        }
    }
    return 0;
}
static int finish(I2C_TypeDef *i2c, int rc)
{
    uint32_t t = sys_ms();
    while ((i2c->ISR & I2C_ISR_STOPF) == 0U && sys_ms() - t <= TMO_MS) { }
    if ((i2c->ISR & (I2C_ISR_NACKF | I2C_ISR_BERR | I2C_ISR_ARLO)) != 0U ||
        (i2c->ISR & I2C_ISR_STOPF) == 0U) {
        rc = -1;
    }
    i2c->ICR = I2C_ICR_STOPCF | I2C_ICR_NACKCF | I2C_ICR_BERRCF | I2C_ICR_ARLOCF;
    if (rc != 0) {                                     /* reset the state machine */
        i2c->CR1 = 0U; (void)i2c->CR1; (void)i2c->CR1; (void)i2c->CR1;
        i2c->CR1 = I2C_CR1_PE;
    }
    return rc;
}
int i2c_write(I2C_TypeDef *i2c, uint8_t addr, const uint8_t *d, size_t n)
{
    if (n > 255U) { return -1; }
    int rc = 0;
    i2c->CR2 = ((uint32_t)addr << 1) | ((uint32_t)n << I2C_CR2_NBYTES_Pos) | I2C_CR2_AUTOEND | I2C_CR2_START;
    for (size_t i = 0U; i < n && rc == 0; i++) {
        rc = wait_flag(i2c, I2C_ISR_TXIS);
        if (rc == 0) { i2c->TXDR = d[i]; }
    }
    return finish(i2c, rc);
}
int i2c_read(I2C_TypeDef *i2c, uint8_t addr, uint8_t *d, size_t n)
{
    if (n == 0U || n > 255U) { return -1; }
    int rc = 0;
    i2c->CR2 = ((uint32_t)addr << 1) | I2C_CR2_RD_WRN | ((uint32_t)n << I2C_CR2_NBYTES_Pos) | I2C_CR2_AUTOEND | I2C_CR2_START;
    for (size_t i = 0U; i < n && rc == 0; i++) {
        rc = wait_flag(i2c, I2C_ISR_RXNE);
        if (rc == 0) { d[i] = (uint8_t)i2c->RXDR; }
    }
    return finish(i2c, rc);
}
