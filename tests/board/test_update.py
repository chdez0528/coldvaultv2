"""Secure boot, signed updates and power cuts. Usage: test_update.py <build/fw-dev>"""
from test_board import *
SIGN = f('sign')
CODE = CVF[HDR:]
def sign(key, ver, floor, code=CODE, slh=None):
    open(f('t.bin'), 'wb').write(code); subprocess.run([SIGN, 'sign', key, slh or 'dev', f('t.bin'), ver, floor, f('t.cvf')], check=True)
    return open(f('t.cvf'), 'rb').read()
def other_key():
    for n in ('k', 'k.c'):
        if os.path.exists(f(n)): os.remove(f(n))
    subprocess.run([SIGN, 'keygen', f('k'), f('k.c')], check=True); return f('k')
def other_slh():
    for n in ('s', 's.c'):
        if os.path.exists(f(n)): os.remove(f(n))
    subprocess.run([SIGN, 'keygen-slh', f('s'), f('s.c')], check=True); return f('s')
def bootmode(b):
    b.keys = {R}; b.power_on(); b.want('Update', 3000); b.keys = set(); b.until(lambda: b.usb.mounted, 5000, 'USB in the update screen')
def begin(b, img):
    for o in range(0, HDR, 1024): c, r = b.ask(0x43, struct.pack('>I', o) + img[o:o + 1024]); assert c == 0x8043, r
    b.send(0x40, b'')
def refused(b, why): c, r = b.recv(); assert c == 0xFFFF and why in r[1:].decode(), (hex(c), r); b.want('Update refused')
def push(b, img, commit=True):
    begin(b, img); b.want('Install version'); b.press(OK, 1700); assert b.recv()[0] == 0x8040
    d = img[HDR:]
    for o in range(0, len(d), 1024): c, r = b.ask(0x41, struct.pack('>I', o) + d[o:o + 1024]); assert c == 0x8041, r
    if commit: return b.ask(0x42, ms=120000)
def app_version(b): b.until(lambda: b.usb.mounted, 5000, 'USB'); return tuple(b.ask(1)[1][3:6])

def t_tamper():
    for name, off in (('code', 0x10000 + HDR + 5000), ('header', 0x1000C), ('unused header', 0x10100), ('Ed25519 signature', 0x103C5), ('SLH-DSA randomizer', 0x10400), ('SLH-DSA few-time part', 0x10400 + 16 + 900), ('SLH-DSA tree part', 0x10400 + 7855), ('padding', 0x10000 + HDR - 1)):
        i = bytearray(IMG); i[off] ^= 1
        b = new(bytes(i)); b.want('No valid firmware', 3000); assert 'Factory' not in b.screen; print('   changed', name, '-> refused to start')
    blank = IMG[:0x10000]; b = new(blank); b.want('No valid firmware', 3000); print('   no app -> update screen')

def t_updates():
    b = new(); factory(b); words = create(b); vault = bytes(b.flash[0xF0000:0xF8000])
    # asked for by the app, confirmed on the device
    b.until(lambda: b.usb.mounted, 5000, 'USB'); assert b.ask(0x3F)[0] == 0x803F; b.want('Update firmware?'); b.press(OK, 1700)
    b.want('Connect USB', 5000); b.until(lambda: b.usb.mounted, 5000, 'USB')
    c, r = b.ask(1); assert r[1] == 0x80 and r[3:6] == b'\\1\\0\\0'.replace(b'\\1', b'\\1') or r[3] == 1
    ram = bytes(b.uc.mem_read(0x20000000, 0xC0000))
    assert not any(w.encode() + b' ' + v.encode() in ram for w, v in zip(words, words[1:])), 'words left in RAM'
    good = sign('dev', '1.4.1', '1.4.0'); ed, slh = other_key(), other_slh()
    for img in (sign(ed, '1.4.1', '1.4.0'), sign('dev', '1.4.1', '1.4.0', slh=slh), sign(ed, '1.4.1', '1.4.0', slh=slh),
                good[:960] + bytes(64) + good[1024:], good[:1024] + bytes(7856) + good[1024 + 7856:],     # one signature left out
                sign('dev', '1.4.2', '1.4.0')[:1024] + good[1024:]):                                     # and one taken from another version
        begin(b, img); refused(b, 'not signed')
    print('   a file with only one good signature is refused, whichever it is')
    c, r = b.ask(0x40, good[:1024]); assert c == 0xFFFF and b'Not an Azael' in r
    b.ask(0x43, bytes(4) + good[:1024]); c, r = b.ask(0x40, b''); assert c == 0xFFFF and b'Not an Azael' in r
    c, r = b.ask(0x43, struct.pack('>I', 1024) + good[1024:2048]); assert c == 0xFFFF and b'out of order' in r
    for o in range(0, 8192, 1024): b.ask(0x43, struct.pack('>I', o) + good[o:o + 1024])
    c, r = b.ask(0x43, struct.pack('>I', 8192) + bytes(1040)); assert c == 0xFFFF and b'out of order' in r; print('   half, misplaced or oversized headers refused')
    bad = bytearray(sign('dev', '1.4.1', '1.4.0')); bad[HDR + 2000] ^= 1
    c, r = push(b, bytes(bad)); assert c == 0xFFFF and b'damaged' in r; print('   wrong key refused, damaged file refused')
    begin(b, sign('dev', '1.4.1', '1.4.0')); b.want('Install version 1.4.1'); b.press(L, 1100); refused(b, 'Cancelled'); b.run(200)
    c, r = b.ask(0x41, bytes(20)); assert c == 0xFFFF; print('   cancel works, data without consent refused')
    c, r = push(b, sign('dev', '1.5.0', '1.4.0')); assert c == 0x8042, r
    b.want('Enter PIN', 60000); assert app_version(b) == VER         # same code, new header
    assert bytes(b.flash[0xF0000:0xF8000])[:0x4000] == vault[:0x4000]; unlock(b); b.want('Ready', 60000)
    assert b.flash[0x1000C:0x10010] == struct.pack('<I', 0x010500); print('   update installed, wallet still there')
    bootmode(b); begin(b, sign('dev', '1.4.9', '1.4.0')); b.want('Older version'); assert 'Install version 1.4.9? OLDER than your 1.5.0.' in b.screen and 'security holes' in b.screen, b.screen
    b.press(L, 1100); refused(b, 'Cancelled'); print('   an older version is called older')
    bootmode(b); begin(b, sign('dev', '1.0.9', '1.0.0')); refused(b, 'too old'); print('   downgrade below the floor refused')

def t_cuts():
    img = sign('dev', '1.4.1', '1.4.0'); base = new(); factory(base)
    snap = bytes(base.flash); random.seed(7); n = 0
    total = len(img) // 16
    for at in [1, 50, total // 2, total - 3, total, total + 1, total + 2, total + 600, total + total // 2, 2 * total - 1, 2 * total + 1]:
        b = base; b.flash[:] = snap; bootmode(b); b.writes = 0; b.cut_at_write = at
        try: push(b, img); b.want('Azael', 60000); cut = False
        except PowerCut: cut = True
        b.cut_at_write = None; b.keys = set(); b.power_on(); b.want('New wallet', 60000)
        v = struct.unpack('<I', b.flash[0x1000C:0x10010])[0]; assert v in (0x010400, 0x010401) and (cut or v == 0x010401); n += 1
        if at > total + 1: assert v == 0x010401, 'a confirmed update must finish'
    print(f'   power cut at {n} points of an update: always starts a complete, signed version')

def t_vault_cuts():
    b = new(); factory(b); restore(b, ABANDON, '86428642'); snap = bytes(b.flash); lost = 0
    import copy
    se, at = copy.deepcopy(b.se), copy.deepcopy(b.at)
    for cut in range(1, 34, 3):
        b.flash[:] = snap; b.se, b.at = copy.deepcopy(se), copy.deepcopy(at); b.power_on(); b.want('Enter PIN'); b.writes = 0; b.cut_at_write = cut
        try: unlock(b, '86428642'); b.want('Ready', 60000)
        except PowerCut: pass
        b.cut_at_write = None; b.keys = set(); b.power_on(); b.run(9000); unlock(b, '86428642'); b.want('Ready', 60000)
    print('   power cut while saving the PIN count: the wallet always opens again')

def t_factory_cut():
    b = new(); b.want('Factory setup', 3000)
    def cut(): b.dead = PowerCut(); b.se.cut_after_putkey = None
    b.se.cut_after_putkey = cut
    try: b.press(OK, 3300); b.want('New wallet'); raise AssertionError('no cut')
    except PowerCut: pass
    b.keys = set(); b.power_on(); b.want('New wallet', 60000); print('   power cut right after the SE050 took its new keys: setup finishes')

def t_setup_cuts():
    """The power goes while the SE050 stores its secret or the encrypted seed, before or after it did."""
    for nth in range(4):
        b = new(); factory(b); left = [nth]
        def cut(oid, done):
            if left[0] == 0: b.dead = PowerCut()
            left[0] -= 1
        b.se.on_file = cut
        try: restore(b, ABANDON, '86428642'); raise AssertionError('no cut')
        except PowerCut: pass
        b.se.on_file = None; b.keys = set(); b.power_on(); b.want('New wallet', 60000)
        restore(b, ABANDON, '86428642'); assert len([o for o in b.se.obj.values() if o['kind'] == 'file']) == 2, 'files left behind'
        b.power_on(); unlock(b, '86428642'); b.want('Ready', 60000)
    print('   power cut while a wallet is being stored: an empty device, and setup works again')

def t_dead_chips():
    b = new(); factory(b)
    for c in (b.se, b.at): c.dead = True; b.power_on(); b.want('failed its check', 60000); c.dead = False
    b.vbus = False; b.power_on(); b.want('New wallet'); n = b.stops; b.until(lambda: b.stops > n, 100000, 'deep sleep'); assert b.pins[('B', 15)] == 0, 'SE050 left on'
    b.run(20); b.press(R); b.want('New wallet'); assert b.pins[('B', 0)] == 1; restore(b, ABANDON, '86428642'); print('   missing chip stops the device; battery sleep and wake work')

if __name__ == '__main__':
    for n, t in (('1 tampered images', t_tamper), ('2 updates', t_updates), ('3 power cuts during update', t_cuts), ('4 power cuts in the vault', t_vault_cuts), ('5 power cut in factory setup', t_factory_cut), ('6 chips and sleep', t_dead_chips), ('7 power cuts while making a wallet', t_setup_cuts)):
        if not only or n[0] in only: print(n); t()
