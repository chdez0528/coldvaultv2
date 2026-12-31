"""Puts the emulated board on TCP, as if plugged into USB, so the real companion
app can talk to it. A robot finger answers. Usage: serve.py <build/fw-dev> <port> <out.cvf>"""
import select, socket
from test_board import *
port, out = int(only[0]), only[1]
open(f('n.bin'), 'wb').write(CVF[HDR:]); subprocess.run([f('sign'), 'sign', 'dev', 'dev', f('n.bin'), '1.5.2', '1.0.0', out], check=True)
b = new(); factory(b); restore(b, ABANDON, '86428642')
srv = socket.create_server(('127.0.0.1', port)); srv.setblocking(False); conn = None; buf = b''
print('ready', flush=True); hold = 0; resets = len(b.trace); seen = set()
while True:
    b.step()
    for t, k in (('Update firmware?', OK), ('Install version 1.5.2', OK)):
        if t in b.screen and t not in seen: seen.add(t); hold = 1900; b.keys = {k}; print('screen:', t, flush=True)
    if hold: hold -= 1; b.keys = b.keys if hold else set()
    if 'Enter PIN' in b.screen and 'Checking' not in b.screen and conn: b.press(R); b.run(300); unlock(b, '86428642'); b.run(3000); print('unlocked, version', b.flash[0x1000C:0x1000F].hex(), flush=True)
    if len(b.trace) != resets:                       # a restart unplugs USB
        resets = len(b.trace)
        if conn: conn.close(); conn = None
    if conn is None and b.usb.mounted:
        try: conn, _ = srv.accept(); conn.setblocking(False); buf = b''
        except BlockingIOError: pass
    if conn and b.usb.mounted:
        if select.select([conn], [], [], 0)[0]:
            try: d = conn.recv(65536)
            except OSError: d = b''
            if not d: conn.close(); conn = None; continue
            buf += d
            while len(buf) >= 64: b.usb.out.append(buf[:64]); buf = buf[64:]
        while b.usb.inn: conn.setblocking(True); conn.sendall(b.usb.inn.pop(0)); conn.setblocking(False)
