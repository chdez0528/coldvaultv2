#!/usr/bin/env python3
"""Azael case for PCB v1.1. Prints three parts: front, back, buttons.

  python3 make_case.py [output folder]      needs numpy and scikit-image

All sizes in millimetres, seen from the front: X to the right, Y up, Z towards you.
The board is 42 x 42 and lies at X 0..42, Y 0..42, Z 0..0.8, screen side up.
Positions come from the placement file: X = x - 7, Y = 129 - y.
"""
import struct, sys
import numpy as np
from skimage.measure import marching_cubes

# ---- measure these on the real parts before printing in quantity
PCB = 0.8               # board thickness as ordered
FPC = 2.0               # height of the screen connector FPC1
GLASS = 1.5             # thickness of the ST7789 panel with its tape
PANEL = (31.52, 33.72)  # its outline
WINDOW = (28.4, 28.4)   # visible opening (27.7 active area plus a little)
WINDOW_UP = 1.1         # active area above the middle: 1.1 with the ribbon at the bottom, -1.1 at the top (then CV_DISP_MADCTL 0xC0)
USB = 3.26              # height of the USB-C socket
BUTTON = 1.5            # height of the switches TS-1187A
PARTS = 2.4             # tallest part on the back that the battery covers (diodes D1, D2)
SHEET = 0.2             # insulating sheet between the parts and the battery
CELL = (32.0, 30.0, 2.0)  # battery 203030 with its protection circuit: across, up, thick
SWELL = 0.3             # room for the cell to swell as it ages
CELL_AT = (7.9, 1.0)    # its lower left corner: clear of USB-C, and far below the antenna
# ---- the case
WALL, FACE, GAP = 1.2, 1.0, 0.4
Z1 = PCB + FPC + GLASS + 0.1            # inside of the front face
Z0 = -(PARTS + SHEET + CELL[2] + SWELL)   # inside of the back
TOP, BOT = Z1 + FACE, Z0 - FACE
IX = (-GAP, 42 + GAP); IY = (-GAP, 42.9)
OX = (IX[0] - WALL, IX[1] + WALL); OY = (IY[0] - WALL, IY[1] + WALL)
SPLIT = Z0 + 0.0                        # the back is a plate with a lip that goes inside

def grid(b, h):
    a = [np.arange(b[i][0] - 2 * h, b[i][1] + 3 * h, h) for i in range(3)]
    return a, np.meshgrid(*a, indexing='ij', sparse=True)
def rect(P, x, y, r=0.0):
    qx = np.abs(P[0] - (x[0] + x[1]) / 2) - (x[1] - x[0]) / 2 + r
    qy = np.abs(P[1] - (y[0] + y[1]) / 2) - (y[1] - y[0]) / 2 + r
    return np.hypot(np.maximum(qx, 0), np.maximum(qy, 0)) + np.minimum(np.maximum(qx, qy), 0) - r
def slab(d, P, z): return np.maximum(d, np.maximum(z[0] - P[2], P[2] - z[1]))
def box(P, x, y, z, r=0.0): return slab(rect(P, x, y, r), P, z)
def soft(P, x, y, z, r, f):
    """Rounded in plan by r, and along the top and bottom edges by f."""
    a = rect(P, x, y, r) + f; b = np.maximum(z[0] - P[2], P[2] - z[1]) + f
    return np.hypot(np.maximum(a, 0), np.maximum(b, 0)) + np.minimum(np.maximum(a, b), 0) - f
def rod(P, c, r, z): return slab(np.hypot(P[0] - c[0], P[1] - c[1]) - r, P, z)
def side(P, y, z, x, r):
    """A rounded slot through a side wall."""
    return np.maximum(rect((P[1], P[2]), y, z, r), np.maximum(x[0] - P[0], P[0] - x[1]))
add = lambda *a: np.minimum.reduce(np.broadcast_arrays(*a))
def cut(a, *b):
    for c in b: a = np.maximum(a, -c)
    return a

BUT = [(13.0, 6.0), (21.0, 6.0), (29.0, 6.0)]
PY = (42.4 - PANEL[1], 42.4); CY = (PY[0] + PY[1]) / 2 + WINDOW_UP
WX = (21 - WINDOW[0] / 2, 21 + WINDOW[0] / 2); WY = (CY - WINDOW[1] / 2, CY + WINDOW[1] / 2)
USB_Y, SW_Y = 14.5, 35.0
USB_LEGS = (USB_Y - 4.32, USB_Y + 4.32)
def openings(P):
    return [side(P, (USB_Y - 4.7, USB_Y + 4.7), (-USB - 0.12, 0.22), (-9, 1), 1.6),              # USB-C
            box(P, (OX[0] - 9, OX[0] + 0.6), (USB_Y - 6.4, USB_Y + 6.4), (-5.3, 1.9), 0.0),        # room for the plug's sleeve
            side(P, (SW_Y - 3.2, SW_Y + 3.2), (-1.9, 0.3), (41, 60), 0.0),                         # Bluetooth switch SW4
            box(P, (OX[1] - 0.5, 60), (SW_Y - 4.4, SW_Y + 4.4), (-2.9, 1.3), 0.0)]                 # finger nail room

def front(P):
    body = soft(P, OX, OY, (BOT, TOP), 3.0, 1.2)
    body = np.maximum(body, SPLIT - P[2])
    hollow = box(P, IX, IY, (-20, Z1), 1.0)
    s = cut(body, hollow)
    inside = np.maximum(rect(P, IX, IY, 1.0), P[2] - Z1 - 0.01)
    ribs = [box(P, (-1, 1.6), (0.5, 41.5), (PCB + 0.05, Z1 + 0.2)), box(P, (40.4, 43), (0.5, 41.5), (PCB + 0.05, Z1 + 0.2)),    # hold the board's edges
            box(P, (21 - PANEL[0] / 2 - 1.05, 21 - PANEL[0] / 2 - 0.25), (12, 41), (PCB + FPC + 0.3, Z1 + 0.2)),                 # guide the screen
            box(P, (21 + PANEL[0] / 2 + 0.25, 21 + PANEL[0] / 2 + 1.05), (12, 41), (PCB + FPC + 0.3, Z1 + 0.2))]
    s = add(s, *[np.maximum(r, inside) for r in ribs])
    s = cut(s, *[box(P, (0.1, 2.5), (y - 1.3, y + 1.3), (PCB - 0.1, PCB + 1.4)) for y in USB_LEGS])   # the legs of USB-C come through a 0.8 mm board
    win = slab(rect(P, WX, WY, 0.8) - np.maximum(P[2] - Z1 - 0.3, 0) * 1.2, P, (Z1 - 0.5, 20))    # opens outwards, so fingers do not catch
    return cut(s, win, *[rod(P, c, 2.4, (Z1 - 1, 20)) for c in BUT], *openings(P),
               side(P, (SW_Y - 3.2, SW_Y + 3.2), (-20, 0.3), (IX[1] - 0.1, 60), 0.0))                 # open to the back, so the switch can slide in
def back(P):
    plate = np.maximum(soft(P, OX, OY, (BOT, TOP), 3.0, 1.2), P[2] - SPLIT)
    c = 0.15
    ring = cut(rect(P, (IX[0] + c, IX[1] - c), (IY[0] + c, IY[1] - c), 0.9), rect(P, (IX[0] + 1.2, IX[1] - 1.2), (IY[0] + 1.2, IY[1] - 1.2), 0.5))
    lip = slab(ring, P, (SPLIT - 0.3, SPLIT + 1.5))
    lip = cut(lip, box(P, (39, 50), (17, 29), (-20, 20)))                                             # room for the battery wires
    posts = [box(P, (x - 0.9, x + 0.9), (y - 0.9, y + 0.9), (SPLIT - 0.3, -0.1)) for x, y in ((1.3, 1.1), (41.1, 0.8), (1.3, 40.9), (40.8, 41.0))]
    posts += [box(P, (9, 33), (IY[0] + c, 0.8), (SPLIT - 0.3, -0.1))]                                 # carries the board's edge below the buttons, so a firm press does not bend it
    x, y, z = CELL_AT[0], CELL_AT[1], (SPLIT - 0.3, min(SPLIT + 1.8, -USB - 0.15))
    frame = [box(P, (x - 1.0, x - 0.2), (y + 1, y + CELL[1] - 1), z), box(P, (x + 1, x + CELL[0] - 1), (y + CELL[1] + 0.2, y + CELL[1] + 1.0), z),
             box(P, (x + CELL[0] + 0.2, x + CELL[0] + 1.0), (y + 3, 17), z)]                          # keeps the battery in place; its wires leave above
    tongue = np.maximum(box(P, (IX[1] + 0.05, 60), (SW_Y - 3.0, SW_Y + 3.0), (SPLIT - 0.3, -2.0)), rect(P, OX, OY, 3.0))   # closes the front's slot below the switch
    s = add(plate, lip, *posts, *frame, tongue)
    return cut(s, *openings(P))
def buttons(P):
    b = [add(rod(P, c, 2.2, (PCB + BUTTON + 0.1, TOP + 0.35)), rod(P, c, 2.7, (PCB + BUTTON + 0.1, PCB + BUTTON + 0.75))) for c in BUT]
    return np.maximum(add(*b), P[1] - (PY[0] - 0.35))      # flat on one side, so the rims stay clear of the screen

def mesh(f, bounds, h):
    a, P = grid(bounds, h)
    d = np.broadcast_to(f(P), [len(x) for x in a]).astype(np.float32)
    v, t, _, _ = marching_cubes(d, 0.0, spacing=(h,) * 3)
    return v + np.array([x[0] for x in a]), t
def save(name, v, t):
    p = v[t].astype('<f4'); n = np.cross(p[:, 1] - p[:, 0], p[:, 2] - p[:, 0]); n /= np.maximum(np.linalg.norm(n, axis=1), 1e-12)[:, None]
    r = np.zeros(len(t), dtype=[('n', '<f4', 3), ('p', '<f4', (3, 3)), ('a', '<u2')]); r['n'], r['p'] = n, p
    with open(name, 'wb') as o: o.write(b'Azael case, mm'.ljust(80, b' ') + struct.pack('<I', len(t)) + r.tobytes())
def check(name, v, t):
    e = np.sort(np.concatenate([t[:, [0, 1]], t[:, [1, 2]], t[:, [2, 0]]]), axis=1)
    _, n = np.unique(e, axis=0, return_counts=True)
    vol = np.einsum('ij,ij->i', v[t[:, 0]], np.cross(v[t[:, 1]], v[t[:, 2]])).sum() / 6
    s = v.max(0) - v.min(0)
    assert (n == 2).all(), f'{name}: {np.sum(n != 2)} open edges'
    assert vol > 0, 'inside out'
    print(f'{name:8} {s[0]:.1f} x {s[1]:.1f} x {s[2]:.1f} mm, {vol / 1000:.2f} cm3, {len(t)} triangles, closed')
    return s
if __name__ == '__main__':
    out = sys.argv[1] if len(sys.argv) > 1 else '.'; h = float(sys.argv[2]) if len(sys.argv) > 2 else 0.2
    allb = (OX, OY, (BOT, TOP + 0.5)); m = {}
    for n, f, b in (('front', front, allb), ('back', back, allb), ('buttons', buttons, ((9, 34), (2, 10), (PCB, TOP + 0.5)))):
        v, t = mesh(f, b, h if n != 'buttons' else 0.1); check(n, v, t); m[n] = (v, t)
        w = v.copy()
        if n == 'front': w[:, 1:] *= -1; w[:, 2] += TOP          # face down on the print bed
        elif n == 'back': w[:, 2] -= BOT
        else: w[:, 2] -= w[:, 2].min()
        save(f'{out}/azael-case-{n}.stl', w, t)
    print(f'closed case: {OX[1] - OX[0]:.1f} x {OY[1] - OY[0]:.1f} x {TOP - BOT:.1f} mm')
