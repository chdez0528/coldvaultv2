#!/usr/bin/env python3
"""Puts every tall part of the board, the screen and the battery into the case and
looks for collisions, then draws the case. Usage: check_fit.py [picture folder]"""
import sys
import numpy as np
import make_case as C
Z = C.PCB
# name, X range, Y range, Z range. Heights from data sheets, with their tolerance.
PARTS = [('board', (0, 42), (0, 42), (0, Z)),
    ('USB-C socket', (0, 7.35), (10.03, 18.97), (-C.USB, 0)), ('Bluetooth module', (14.5, 27.5), (21.9, 40.0), (-2.2, 0)),
    ('diode D1', (26.7, 31.9), (9.9, 12.5), (-2.4, 0)), ('diode D2', (34.1, 39.3), (8.5, 11.1), (-2.4, 0)),
    ('switch SW4', (38.2, 41.0), (31.7, 38.3), (-1.5, 0)), ('charger U2', (38.0, 41.0), (1.9, 4.9), (-1.3, 0)), ('main chip', (16.5, 23.5), (12.6, 19.6), (-0.7, 0)),
    ('battery wires', (33.8, 41.4), (20, 30), (-2.0, 0)), ('wires to the battery', (40.1, 42.0), (18, 28), (C.Z0 + 0.9, -0.5)),
    ('screen connector', (14.5, 27.5), (15.6, 20.6), (Z, Z + C.FPC)), ('screen', (21 - C.PANEL[0] / 2, 21 + C.PANEL[0] / 2), C.PY, (Z + C.FPC + 0.05, Z + C.FPC + C.GLASS + 0.05)),
    ('battery 203030', (C.CELL_AT[0], C.CELL_AT[0] + C.CELL[0]), (C.CELL_AT[1], C.CELL_AT[1] + C.CELL[1]), (C.Z0 + 0.02, C.Z0 + C.SWELL + C.CELL[2]))]
PARTS += [(f'USB-C leg {i + 1}', (x - 0.6, x + 0.6), (y - 0.9, y + 0.9), (Z, Z + 1.2)) for i, (x, y) in enumerate((x, y) for x in (1.31, 5.49) for y in C.USB_LEGS)]   # worst case: 2 mm long
PARTS += [(f'button {i + 1}', (x - 2.6, x + 2.6), (3.4, 8.6), (Z, Z + C.BUTTON)) for i, (x, _) in enumerate(C.BUT)]
def points(b, n=0.25):
    g = np.meshgrid(*[np.linspace(a + 0.02, z - 0.02, max(3, int((z - a) / n))) for a, z in b], indexing='ij')
    return [q.ravel() for q in g]
bad = 0
for name, *b in PARTS:
    P = points(b)
    for part, f in (('front', C.front), ('back', C.back), ('buttons', C.buttons)):
        d = f(P).min()
        if d < 0: bad += 1; print(f'COLLISION {name} with the {part}, {-d:.2f} mm deep')
P = points((C.OX, C.OY, (C.BOT, C.TOP + 0.4)), 0.3)
for a, fa, b_, fb in (('front', C.front, 'back', C.back), ('front', C.front, 'buttons', C.buttons)):
    d = np.maximum(fa(P), fb(P)).min()
    if d < -0.02: bad += 1; print(f'COLLISION {a} with {b_}, {-d:.2f} mm deep')
B = dict((n, b) for n, *b in PARTS)
for n, b in B.items():                      # the battery against everything on the board
    if n != 'battery 203030' and all(min(p[1], q[1]) - max(p[0], q[0]) > 0.001 for p, q in zip(b, B['battery 203030'])): bad += 1; print('COLLISION battery with', n)
print('no collisions' if not bad else f'{bad} collisions')

def render(scene, view, scale, size, name, light=(-0.35, 0.55, 0.75)):
    """Parts as dense points with a depth buffer. scene: (vertices, triangles, colour)."""
    from PIL import Image
    ax, ay = np.radians(view); W, H = size
    R = np.array([[1, 0, 0], [0, np.cos(ax), -np.sin(ax)], [0, np.sin(ax), np.cos(ax)]]) @ np.array([[np.cos(ay), 0, np.sin(ay)], [0, 1, 0], [-np.sin(ay), 0, np.cos(ay)]])
    zb = np.full(W * H, -1e9); im = np.full((W * H, 4), 0.0); L = np.array(light) / np.linalg.norm(light); mid = None
    allv = np.concatenate([v for v, _, _ in scene]) @ R.T; mid = (allv.max(0) + allv.min(0)) / 2
    for v, t, col in scene:
        p = v[t] @ R.T - mid; n = np.cross(p[:, 1] - p[:, 0], p[:, 2] - p[:, 0]); ln = np.linalg.norm(n, axis=1); ok = ln > 1e-9; p, n, ln = p[ok], n[ok], ln[ok]; n /= ln[:, None]
        k = n[:, 2] > 0; p, n, ln = p[k], n[k], ln[k]
        m = max(1, int(np.ceil(np.sqrt(ln.max()) * scale * 1.1))) if len(ln) < 200 else max(2, int(np.ceil(np.sqrt(np.percentile(ln, 99)) * scale * 1.2)))
        for i in range(m + 1):
            for j in range(m + 1 - i):
                q = (p[:, 0] * i + p[:, 1] * j + p[:, 2] * (m - i - j)) / m
                x = np.round(q[:, 0] * scale + W / 2).astype(int); y = np.round(H / 2 - q[:, 1] * scale).astype(int)
                g = (x >= 0) & (x < W) & (y >= 0) & (y < H); idx = y[g] * W + x[g]; z = q[g, 2]
                o = np.argsort(z); idx, z, nn = idx[o], z[o], n[g][o]
                up = z > zb[idx]; idx, z, nn = idx[up], z[up], nn[up]; zb[idx] = z
                s = 0.42 + 0.5 * np.clip(nn @ L, 0, 1) + 0.28 * np.clip(nn @ np.array([0.1, 0.25, 0.96]), 0, 1) ** 24
                im[idx, :3] = np.clip(np.array(col)[None] * s[:, None], 0, 1); im[idx, 3] = 1
    a = (im.reshape(H, W, 4) * 255).astype(np.uint8); Image.fromarray(a).resize((W // 2, H // 2), Image.LANCZOS).save(name)
def cuboid(b, r=None):
    c = np.array([[b[0][i], b[1][j], b[2][k]] for i in (0, 1) for j in (0, 1) for k in (0, 1)], float)
    return c, np.array([[0, 1, 3], [0, 3, 2], [4, 6, 7], [4, 7, 5], [0, 4, 5], [0, 5, 1], [2, 3, 7], [2, 7, 6], [0, 2, 6], [0, 6, 4], [1, 5, 7], [1, 7, 3]])
if __name__ == '__main__' and len(sys.argv) > 1:
    o = sys.argv[1]; al = (C.OX, C.OY, (C.BOT, C.TOP + 0.5)); h = 0.2
    F, B, K = C.mesh(C.front, al, h), C.mesh(C.back, al, h), C.mesh(C.buttons, ((9, 34), (2, 10), (Z, C.TOP + 0.5)), 0.1)
    dark, warm, green, black, silver, foil = (0.17, 0.19, 0.22), (0.95, 0.62, 0.16), (0.08, 0.36, 0.25), (0.05, 0.05, 0.06), (0.75, 0.76, 0.78), (0.62, 0.64, 0.68)
    col = {'board': green, 'screen': black, 'battery 203030': foil, 'USB-C socket': silver, 'Bluetooth module': silver}
    inner = lambda dz: [(cuboid(b)[0] + [0, 0, dz(n)], cuboid(b)[1], col.get(n, black)) for n, *b in PARTS if 'wires' not in n]
    render([(*F, dark), (*B, dark), (*K, warm)] + inner(lambda n: 0), (0, 0), 24, (1200, 2000), o + '/front.png')
    render([(*F, dark), (*B, dark), (*K, warm)] + inner(lambda n: 0), (-52, -28), 22, (1500, 1700), o + '/angle.png')
    render([(*F, dark), (*B, dark), (*K, warm)] + inner(lambda n: 0), (0, 90), 22, (500, 1900), o + '/side.png')
    lift = {'screen': 24, 'battery 203030': -8}
    render([(F[0] + [0, 0, 40], F[1], dark), (K[0] + [0, 0, 56], K[1], warm), (B[0] - [0, 0, 26], B[1], dark)] + inner(lambda n: lift.get(n, 6)), (-62, -30), 15, (1500, 1900), o + '/exploded.png')
