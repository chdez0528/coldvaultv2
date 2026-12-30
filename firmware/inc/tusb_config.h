#ifndef TUSB_CONFIG_H
#define TUSB_CONFIG_H
#define CFG_TUSB_MCU               OPT_MCU_STM32U5
#define CFG_TUSB_OS                OPT_OS_NONE
#define CFG_TUSB_DEBUG             0
#define CFG_TUD_ENABLED            1
#define CFG_TUD_MAX_SPEED          OPT_MODE_FULL_SPEED
#define CFG_TUD_ENDPOINT0_SIZE     64
#define CFG_TUD_HID                1
#define CFG_TUD_HID_EP_BUFSIZE     64
#define CFG_TUH_ENABLED            0
#endif
