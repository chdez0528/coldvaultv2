/* The Azael mark: an A in green and cyan with a white keyhole. */
#include "cv_gfx.h"

/* Drawn row by row from the shape in app/cmd/azael/icon.ico, 48 pixels high. */
void cv_logo(int x, int y)
{
    for (int r = 0; r < 48; r++) {
        int half = 1 + ((r * 25) / 48);                       /* outer edge, from the middle */
        int gap = (r <= 24) ? 0 : (((r - 24) * 12) / 24);     /* the opening of the A */
        cv_gfx_rect(x + 25 - half, y + r, half - gap, 1, (r < 24) ? 0x6F56U : 0x3F55U);
        cv_gfx_rect(x + 25 + gap, y + r, half - gap, 1, (r < 16) ? 0x2F36U : ((r < 32) ? 0x36D9U : 0x3EDDU));
    }
    cv_gfx_rect(x + 23, y + 33, 4, 1, 0xFFFFU);
    cv_gfx_rect(x + 22, y + 34, 6, 5, 0xFFFFU);
    cv_gfx_rect(x + 23, y + 39, 4, 4, 0xFFFFU);
    cv_gfx_rect(x + 22, y + 43, 6, 5, 0xFFFFU);
}
