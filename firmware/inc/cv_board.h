/**
 * @file cv_board.h
 * @brief Pin map for PCB ColdVault STM32U585 v1.0.
 *
 * Traced from the 2026-12-30 Gerber copper, not from a schematic. See
 * docs/PINMAP.md. Check it against the schematic before relying on it.
 */
#ifndef CV_BOARD_H
#define CV_BOARD_H

/* U5 SE050C1, I2C1 (AF4) */
#define CV_SE050_ADDR            0x48U
/* PB6 SCL, PB7 SDA, PB15 ENA (active high, 10k pull-down) */

/* U6 ATECC608B, I2C2 (AF4) */
#define CV_ATECC_ADDR            0x60U
/* PB13 SCL, PB14 SDA */

/* ST7789 240x240 on SPI1 (AF5): PA5 SCK, PA7 MOSI, PA4 CS, PA6 D/C, PB1 RST,
 * PB0 backlight (active high through Q1) */
#define CV_DISP_WIDTH            240U
#define CV_DISP_HEIGHT           240U
#define CV_DISP_MADCTL           0x00U   /* 0x00: ribbon of the panel at the bottom; 0xC0: at the top */

/* Left to right with the buttons below the screen: SW1 back, SW2 OK, SW3 next.
 * Holding SW3 while the device starts opens the update screen. SW1 is ACTIVE HIGH and shared with BOOT0 (PH3); SW2 (PB4) and SW3
 * (PB5) are active low. SW1+SW2 together pull NRST low through Q2. */
#define CV_BTN_DEBOUNCE_MS       35U
#define CV_BTN_CONFIRM_HOLD_MS   1500U

/* Radio: PA1 enables load switch U8, then physical switch SW4, then nRF52840.
 * PH0/PH1 reach the nRF SWDIO/SWCLK, PA8 its reset. */

#define CV_USB_VID               0x1209U /* pid.codes test VID, register first */
#define CV_USB_PID               0xC01DU

#define CV_IDLE_LOCK_TIMEOUT_MS  300000U
#define CV_REVIEW_TIMEOUT_MS     120000U

#endif
