#ifndef CV_RADIO_H
#define CV_RADIO_H
#include <stdbool.h>
#include <stdint.h>
extern const uint32_t cv_radio_image[];         /* the Bluetooth chip's program, made by firmware/radio/build.sh */
extern const uint32_t cv_radio_words;
void radio_power(bool on);
void radio_poll(void);                          /* call often; reports through cv_app_radio_event and _rx */
void radio_send(const uint8_t pkt[64]);
void radio_drop(void);
int  radio_program(void);                       /* loads the program over the chip's debug port */
#endif
