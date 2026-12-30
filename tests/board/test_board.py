"""End-to-end test of the images that go on the board. Usage: test_board.py <build/fw-dev>"""
import os, sys, struct, subprocess, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from board import *
D = sys.argv[1]; only = sys.argv[2:]
def f(n): return os.path.join(D, n)
IMG = open(f('coldvault-1.0.0-factory.bin'), 'rb').read()
CVF = open(f('coldvault-1.0.0.cvf'), 'rb').read()
def new(image=IMG, **k): return Board(image, f('boot.elf'), f('app.elf'), **k)
L, OK, R = 1, 2, 3

def pin_digit(b):                           # the big digit is the one-character text
    b.until(lambda: any(len(t) == 1 and t.isdigit() for t in b.texts), 5000, 'digit')
    return int([t for t in b.texts if len(t) == 1 and t.isdigit()][0])
def pin(b, code):
    for c in code:
        d, w = pin_digit(b), int(c)
        up = (w - d) % 10
        for _ in range(min(up, 10 - up)): b.press(R if up <= 5 else L)
        b.press(OK); b.run(250)
    assert b.screen.count('hold OK done'), 'PIN digits lost'; b.press(OK, 1700)
def factory(b):
    b.want('Factory setup', 3000); b.press(OK, 3300); b.want('ColdVault', 60000)
def create(b, code='1357'):
    b.want('New wallet'); b.press(OK); b.want('Your 24 words'); b.press(OK)
    words = []
    for i in range(24):
        b.want(f'Word {i + 1} of 24'); words.append(b.texts[-1]); b.press(R)
    for _ in range(3):
        b.until(lambda: b.texts and b.texts[0].endswith('?'), 5000, 'question'); n = int(b.texts[0].split()[1][:-1])
        opts = b.texts[-4:]
        for _ in range(opts.index(words[n - 1])): b.press(R)
        q = b.texts[0]; b.press(OK); b.until(lambda: b.texts and b.texts[0] != q, 5000, 'next question')
    b.want('Choose a PIN'); pin(b, code); b.want('Repeat PIN'); pin(b, code); b.want('Wallet created', 120000); b.press(OK); b.want('Ready')
    return words
def unlock(b, code='1357'): b.want('Enter PIN'); pin(b, code)

def t_first_day():
    b = new(fast_lcd=False)
    b.want('Factory setup', 3000)
    want = struct.pack('>57600H', *struct.unpack('<57600H', b.fb))
    b.until(lambda: getattr(b, 'panel', b'') == want, 5000, 'the panel to show what was drawn')
    assert b.pins[('A', 1)] == 0 and b.pins[('A', 8)] == 0, 'radio must be off'
    b.fast = True
    factory(b)
    assert b.se.keys != SE050.FACTORY and b.at.cfg[86] == b.at.cfg[87] == 0 and b.at.slot0 != b'\xff' * 32
    words = create(b)
    assert len(set(words)) > 15
    print('   factory setup, chips keyed and locked, wallet created')
    return b, words

PATH_ETH = struct.pack('>B5I', 5, 0x8000002C, 0x8000003C, 0x80000000, 0, 0)
PATH_SOL = struct.pack('>B4I', 4, 0x8000002C, 0x800001F5, 0x80000000, 0x80000000)
ABANDON = ['abandon'] * 11 + ['about']

def type_words(b, words):
    for n, w in enumerate(words):
        typed = 0
        while True:
            b.until(lambda: b.texts and b.texts[0].startswith(f'Word {n + 1} of') and len(b.texts) >= 5, 5000, f'word {n + 1}')
            for _ in range(60):
                cur = [t for t in b.texts if t not in ('<', 'OK', '>', 'hold < undo') and not t.startswith('Word ') and not t.endswith('_')]
                if cur[0] in (w, w[typed:typed + 1]): break
                b.press(R)
            else: raise AssertionError('letter not offered: ' + w)
            last = cur[0] == w and len(w) > 1
            b.press(OK); typed += 1
            if last: break
def restore(b, words, code):
    b.want('Restore wallet'); b.press(R); b.press(OK); b.want('How many?')
    if len(words) == 24: b.press(R)
    b.press(OK); type_words(b, words)
    b.want('Choose a PIN'); pin(b, code); b.want('Repeat PIN'); pin(b, code); b.want('Wallet restored', 120000); b.press(OK); b.want('Ready')

def t_restart_and_lock(b):
    vault = bytes(b.flash[0xF0000:0xF4000])
    b.power_on(); b.usb.out.clear()
    unlock(b); b.want('Ready', 60000)
    b.press(R); b.press(OK); b.want('Enter PIN')
    pin(b, '9753'); b.want('Wrong PIN. 7 tries left.', 60000)
    b.run(1500); unlock(b); b.want('Ready', 60000)
    assert vault != bytes(b.flash[0xF0000:0xF4000])
    print('   power cycle, unlock, lock, wrong PIN, unlock')

def t_known_wallet_and_signing():
    b = new(); factory(b); restore(b, ABANDON, '8642')
    b.until(lambda: b.usb.mounted, 5000, 'USB to enumerate')
    assert b.usb.desc['8006000100001200'][8:12] == struct.pack('<HH', 0x1209, 0xC01D)
    c, r = b.ask(1); assert c == 0x8001 and r[0] == 2 and r[1] & 0x87 == 6 and r[3:6] == b'\1\0\0', (c, r)
    c, r = b.ask(0x10, b'\0\2\0' + PATH_ETH); assert (c, r) == (0x8010, b'0x9858EfFD232B4033E47d90003D41EC34EcaEda94'), (c, r)
    c, r = b.ask(0x10, b'\0\3\0' + PATH_SOL); assert (c, r) == (0x8010, b'HAgk14JpMQLgt6rVgv7cBQFJWFto5Dqxi472uT3DKpqk'), (c, r)
    # send 0.01 ETH on Sepolia; every page must be seen before the hold counts
    to = bytes.fromhex('d8da6bf26964af9d7eed9e03e53415d37aa96045')
    body = bytes.fromhex('83aa36a7' '05' '843b9aca00' '8506fc23ac00' '825208' '94') + to + bytes.fromhex('87' '2386f26fc10000' '80' 'c0')
    raw = b'\x02' + bytes([0xC0 + len(body)]) + body
    b.send(0x20, b'\0\2' + PATH_ETH + raw)
    b.want('You are sending'); assert '0.01 ETH' in b.screen
    b.press(OK, 1700); assert 'You are sending' in b.screen, 'signed without review'
    b.press(R); b.want('0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045'); b.press(R); b.want('Ethereum Sepolia (test)'); b.press(R); b.want('Sign?')
    b.press(OK, 1800); c, sig = b.recv(); assert c == 0x8020 and len(sig) == 65
    open(f('sig.txt'), 'w').write(raw.hex() + ' ' + sig.hex() + '\n')
    b.want('Signed'); b.press(OK)
    c, r = b.ask(0x20, b'\0\2' + PATH_ETH + raw[:-1] + b'\xc1'); assert c == 0xFFFF
    c, r = b.ask(0x20, b'\0\1' + struct.pack('>B5I', 5, 0x80000054, 0x80000000, 0x80000000, 0, 0) + bytes(200)); assert c == 0xFFFF, 'Bitcoin must refuse'
    print('   restored a published test wallet: addresses match, transaction signed over USB')
    return b

def t_eight_wrong(b):
    b.press(R); b.press(OK); u, s = [k for k, o in b.se.obj.items() if o['kind'] == 'pin'][0], [k for k, o in b.se.obj.items() if o['kind'] == 'file'][0]
    b.want('Enter PIN')
    for i in range(8):
        pin(b, '9191' if i % 2 else '2727')
        if i < 7: b.want(f'{7 - i} tries left', 60000); b.run((1000 << i) + 300)
    b.want('Device erased', 60000)
    assert s not in b.se.obj, 'the secret is still in the SE050'
    assert u in b.se.obj and b.se.obj[u]['bad'] == 8, 'the PIN object must stay dead'
    assert bytes(b.flash[0xF0000:0xF4000]) == b'\xff' * 0x4000
    b.press(OK, 1700); b.want('New wallet'); w = create(b, '7410')
    assert len([o for o in b.se.obj.values() if o['kind'] == 'pin']) == 2, 'a new wallet must use a new PIN object'
    print('   eight wrong PINs erase flash and chip; a new wallet gets a fresh PIN object')

def t_flash_rollback():
    """Someone copies the flash back after every guess. The chip must still count."""
    b = new(); factory(b); restore(b, ABANDON, '8642'); b.press(R); b.press(OK); b.want('Enter PIN')
    for i in range(8):
        saved = bytes(b.flash)
        pin(b, '9191'); b.until(lambda: 'Wrong PIN' in b.screen or 'erased' in b.screen, 60000, 'answer')
        b.flash[:] = saved; b.at.count = 1; b.power_on(); b.want('Enter PIN'); b.run(300)
    b.run(130000 if 'Wait' in b.screen else 0)
    pin(b, '8642'); b.until(lambda: 'tries left' in b.screen or 'erased' in b.screen or 'error' in b.screen, 200000, 'answer')
    assert 'Ready' not in b.screen
    print('   restoring flash and faking the counter does not buy extra tries:', b.screen.split(' | ')[-1])

if __name__ == '__main__':
    print('1 first start'); b, w = t_first_day()
    print('2 restart'); t_restart_and_lock(b)
    print('3 signing'); b = t_known_wallet_and_signing()
    print('4 wrong PINs'); t_eight_wrong(b)
    print('5 flash rollback'); t_flash_rollback()
