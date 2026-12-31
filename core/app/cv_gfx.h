#ifndef CV_GFX_H
#define CV_GFX_H
#include <stdint.h>
extern uint16_t cv_fb[240U * 240U];
void cv_gfx_clear(uint16_t c);
void cv_gfx_rect(int x, int y, int w, int h, uint16_t c);
int  cv_gfx_text(int x, int y, int k, const char *s, uint16_t c);
void cv_gfx_center(int y, int k, const char *s, uint16_t c);
/* Wraps on spaces, or anywhere if a word is too long. Returns the next y. */
int  cv_gfx_wrap(int x, int y, int k, int width, const char *s, uint16_t c);
/* The product mark, 50 by 48 pixels. In cv_logo.c, not in the bootloader. */
void cv_logo(int x, int y);
#endif
