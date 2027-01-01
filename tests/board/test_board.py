"""End-to-end test of the images that go on the board. Usage: test_board.py <build/fw-dev>"""
import os, re, sys, struct, subprocess, hashlib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from board import *
D = sys.argv[1]; only = sys.argv[2:]
def f(n): return os.path.join(D, n)
VER = tuple(int(x) for x in re.findall(r'_(?:MAJOR|MINOR|PATCH) (\d+)U', open(os.path.join(HERE, '../../core/app/include/cv_version.h')).read())); V = '%d.%d.%d' % VER
IMG = open(f(f'azael-{V}-factory.bin'), 'rb').read()
CVF = open(f(f'azael-{V}.cvf'), 'rb').read()
HDR = 9216                                  # firmware file header, both signatures in it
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
    b.want('Factory setup', 3000); b.press(OK, 3300); b.want('Azael', 60000)
def create(b, code='13571357'):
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
def unlock(b, code='13571357'): b.want('Enter PIN'); pin(b, code)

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
    pin(b, '97539753'); b.want('Wrong PIN. 7 tries left.', 60000)
    b.run(1500); unlock(b); b.want('Ready', 60000)
    assert vault != bytes(b.flash[0xF0000:0xF4000])
    print('   power cycle, unlock, lock, wrong PIN, unlock')

def t_known_wallet_and_signing():
    b = new(); factory(b); restore(b, ABANDON, '86428642')
    b.until(lambda: b.usb.mounted, 5000, 'USB to enumerate')
    assert b.usb.desc['8006000100001200'][8:12] == struct.pack('<HH', 0x1209, 0xC01D)
    c, r = b.ask(1); assert c == 0x8001 and r[0] == 2 and r[1] & 0x87 == 6 and r[3:6] == bytes(VER), (c, r)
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
    bitcoin(b)
    print('   restored a published test wallet: addresses match, transaction signed over USB')
    return b

PATH_BTC = struct.pack('>B3I', 3, 0x80000054, 0x80000000, 0x80000000)
def dsha(d): return hashlib.sha256(hashlib.sha256(d).digest()).digest()
def h160(d): return hashlib.new('ripemd160', hashlib.sha256(d).digest()).digest()
def prev(b, tx, vout, first):
    r = None
    for i in range(0, len(tx), 700):
        fl = (1 | (4 if first else 0) if i == 0 else 0) | (2 if i + 700 >= len(tx) else 0)
        r = b.ask(0x21, bytes([fl]) + struct.pack('>I', vout) + tx[i:i + 700])
    return r
def bitcoin(b):
    """Two inputs, change, and every signature checked by an independent library."""
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    from cryptography.hazmat.primitives import hashes
    c, r = b.ask(0x10, b'\0\1\0' + struct.pack('>B5I', 5, 0x80000054, 0x80000000, 0x80000000, 0, 0)); assert r == b'bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu', r
    c, r = b.ask(0x11, b'\0\1'); assert c == 0x8011 and r[:33].hex() == '02707a62fdacc26ea9b63b1c197906f56ee0180d0bcf1966e1a2da34f5f3a09a9b' and r[33:].hex() == '4a53a0ab21b9dc95869c4e92a161194e03c0ef3ff5014ac692f433c4765490fc'
    out = lambda v, s: struct.pack('<Q', v) + bytes([len(s)]) + s
    amounts = [3000000, 7000000]
    big = struct.pack('<I', 2) + b'\x01' + bytes(36) + b'\xfd\x00\x10' + bytes(4096) + b'\xff' * 4 + b'\x02' + out(amounts[0], b'\0\x14' + bytes(20)) + out(amounts[1], b'\0\x14' + bytes(20)) + bytes(4)
    pts = [dsha(big) + struct.pack('<I', i) for i in range(2)]
    pay = b'\0\x14' + bytes.fromhex('751e76e8199196d454941c45d1b3a323f1433bd6')
    req = b'\x01\x02' + pts[0] + b'\0' + struct.pack('<I', 0) + pts[1] + b'\1' + struct.pack('<I', 0) + b'\x02' + struct.pack('<Q', 8000000) + b'\0' + bytes([len(pay)]) + pay + struct.pack('<Q', 1998000) + b'\1' + struct.pack('<I', 0)
    ask = b'\0\1' + PATH_BTC + req
    c, r = b.ask(0x20, ask); assert c == 0xFFFF, 'signed amounts nobody proved'
    assert prev(b, big, 0, True)[0] == 0x8021 and prev(b, big, 1, False)[0] == 0x8021
    b.send(0x20, ask); b.want('0.08000000 BTC'); b.press(R); b.want('bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4'.lower()); b.press(R); b.want('Bitcoin'); b.press(R); b.want('0.00002000 BTC')
    b.press(OK, 1800); c, sig = b.recv(); assert c == 0x8020 and len(sig) == 194, (c, len(sig))
    change = b'\0\x14' + h160(bytes.fromhex('03025324888e429ab8e3dbaf1f7802648b9cd01e9b418485c5fa4c1b9b5700e1a6'))
    outs = out(8000000, pay) + out(1998000, change); seq = b'\xfd\xff\xff\xff'
    for i in range(2):
        pub, rs = sig[97 * i:97 * i + 33], sig[97 * i + 33:97 * i + 97]
        m = struct.pack('<I', 2) + dsha(b''.join(pts)) + dsha(seq * 2) + pts[i] + b'\x19\x76\xa9\x14' + h160(pub) + b'\x88\xac' + struct.pack('<Q', amounts[i]) + seq + dsha(outs) + struct.pack('<II', 0, 1)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), pub).verify(utils.encode_dss_signature(int.from_bytes(rs[:32], 'big'), int.from_bytes(rs[32:], 'big')), dsha(m), ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    assert sig[:33].hex() == '0330d54fd0dd420a6e5f8d3624f5f3482cae350f79d5f0753bf5beef9c2d91af3c'
    b.want('Signed'); b.press(OK); print('   Bitcoin: account, change and both signatures check out independently; unproven amounts refused')

def t_tokens(b):
    """1000 USDT on BNB Smart Chain has 18 decimals there, not 6."""
    to = bytes.fromhex('d8da6bf26964af9d7eed9e03e53415d37aa96045'); usdt = bytes.fromhex('55d398326f99059ff775485246999027b3197955')
    data = bytes.fromhex('a9059cbb') + bytes(12) + to + (1000 * 10**18).to_bytes(32, 'big')
    body = b'\x38\x05\x84' + bytes.fromhex('3b9aca00') + b'\x84' + bytes.fromhex('3b9aca00') + b'\x82\xea\x60\x94' + usdt + b'\x80\xb8\x44' + data + b'\xc0'
    b.send(0x20, b'\0\2' + PATH_ETH + b'\x02\xf8' + bytes([len(body)]) + body)
    b.want('1000.0 USDT'); b.press(R); b.press(R); b.want('BNB Smart Chain'); b.press(R); b.press(R); b.want('0.00006 BNB'); b.press(L, 1100); assert b.recv()[0] == 0xFFFF; b.want('Rejected'); b.press(OK)
    print('   token table: right amount, network and fee coin on BNB Smart Chain')

def t_identity(b):
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    from cryptography.hazmat.primitives import hashes
    from cryptography.exceptions import InvalidSignature
    sh = lambda *a: hashlib.sha256(b''.join(a)).digest()
    def ask():
        n = os.urandom(32); c, r = b.ask(0x12, n); assert c == 0x8012 and len(r) > 138, (c, r)
        ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), r[8:73]).verify(r[138:], b'ColdVault genuine check v1' + r[:8] + n, ec.ECDSA(hashes.SHA256())); return r
    r = ask(); assert r[73] == 0
    k = ed25519.Ed25519PrivateKey.from_private_bytes(sh(b'ColdVault development certificate key, public on purpose'))
    assert b.ask(0x13, ed25519.Ed25519PrivateKey.generate().sign(sh(b'ColdVault device v1', r[:73])))[0] == 0xFFFF, 'certificate from a stranger'
    d = sh(b'ColdVault device v1', r[:73]); cert = k.sign(d); assert b.ask(0x13, cert)[0] == 0xFFFF, 'certified without the SLH-DSA certificate'
    subprocess.run([f('sign'), 'devcert-slh', d.hex(), f('cert')], check=True); slh = open(f('cert'), 'rb').read(); parts = [slh[i:i + 1024] for i in range(0, 7856, 1024)]
    def store(ps): return [b.ask(0x14, bytes([i]) + p)[0] for i, p in enumerate(ps)] == [0x8014] * len(ps)
    bad = list(parts); bad[4] = bytes(1024); assert store(bad) and b.ask(0x13, cert)[0] == 0xFFFF, 'certified with a damaged SLH-DSA certificate'
    assert b.ask(0x14, b'\3' + parts[3])[0] == 0xFFFF, 'written over'
    for x in (b'', b'\10', b'\0' + parts[0][:-1], b'\7' + parts[0]): assert b.ask(0x14, x)[0] == 0xFFFF, x[:1]
    assert store(parts[:3]); b.power_on(); unlock(b, '86428642'); b.want('Ready', 60000); assert store(parts)       # interrupted, then from the start
    c, m = b.ask(0x13, cert); assert c == 0x8013, (c, m)
    assert b''.join(b.ask(0x14, bytes([i]))[1] for i in range(8)) == slh; assert b.ask(0x14, b'\0' + parts[0])[0] == 0xFFFF, 'replaced after certification'
    assert b.ask(0x13, cert)[0] == 0xFFFF, 'certified twice'
    q = ask(); assert q[73] == 1 and q[74:138] == cert and q[8:73] == r[8:73]
    o = b.se.obj['44000001']; assert not any(p & (SE050.DELETE | 0x00100000 | 0x00080000) for _, p in o['policy']), 'the identity key could be replaced'
    print('   identity: proven with the chip\'s own key, certified once, strangers refused')

def t_off(b):
    sleeps = len(b.trace)
    b.press(R, 2200); b.run(400); assert not b.lcd_on() and not b.usb_joined(), 'still on'
    b.press(OK, 1700); b.press(L, 1100); b.press(R, 600); b.run(200); assert not b.lcd_on(), 'a short press must not switch it on'
    b.press(R, 2300); b.want('Enter PIN', 5000); assert b.lcd_on() and b.usb_joined()
    unlock(b, '86428642'); b.want('Ready', 60000); print('   holding the right button switches off and on, and locks')

def t_dead_chip(b):
    b.press(R); b.press(OK); b.want('Enter PIN'); n = b.at.count; b.se.dead = True
    pin(b, '86428642'); b.want('Error', 60000); b.run(300)
    assert b.at.count == n, 'a chip fault used up PIN tries'; b.power_on(); b.want('failed its check', 60000); b.se.dead = False
    b.power_on(); pin(b, '86428642'); b.want('Ready', 60000); print('   a dead SE050 is reported and costs no PIN try; the wallet opens once it answers')

def pins(b): return [k for k, o in b.se.obj.items() if o['kind'] == 'pin' and k != '7fff0207']     # without the chip's own user for the channel
def t_eight_wrong(b):
    b.press(R); b.press(OK); u, s = pins(b)[0], [k for k, o in b.se.obj.items() if o['kind'] == 'file']; assert len(s) == 2
    b.want('Enter PIN')
    for i in range(8):
        pin(b, '91919191' if i % 2 else '27272727')
        if i < 7: b.want(f'{7 - i} tries left', 60000); b.run((1000 << i) + 300)
    b.want('Device erased', 60000)
    assert not any(k in b.se.obj for k in s), 'the secret or the encrypted seed is still in the SE050'
    assert u in b.se.obj and b.se.obj[u]['bad'] == 8, 'the PIN object must stay dead'
    assert bytes(b.flash[0xF0000:0xF4000]) == b'\xff' * 0x4000
    b.press(OK, 1700); b.want('New wallet'); w = create(b, '74107410')
    assert len(pins(b)) == 2, 'a new wallet must use a new PIN object'
    assert len([o for o in b.se.obj.values() if o['kind'] == 'file']) == 2, 'files left behind'
    print('   eight wrong PINs erase flash and chip; a new wallet gets a fresh PIN object')

def t_mistakes_then_right():
    """Refused PINs, then the right one, without a restart in between."""
    b = new(); factory(b); restore(b, ABANDON, '86428642')
    for _ in range(2):
        b.press(R); b.press(OK); b.want('Enter PIN')
        for i in range(5):
            pin(b, '91919191' if i % 2 else '27272727'); b.want(f'{7 - i} tries left', 60000); b.run((1000 << i) + 300)
        pin(b, '86428642'); b.until(lambda: 'Ready' in b.screen or 'fault' in b.screen, 60000, 'answer')
        assert 'Ready' in b.screen, b.screen
        assert [b.se.obj[k]['bad'] for k in pins(b)] == [0], 'the right PIN must give all tries back'
    print('   five wrong PINs, then the right one, twice without a restart: opens, all tries back')

def t_flash_rollback():
    """Someone copies the flash back after every guess. The chip must still count."""
    b = new(); factory(b); restore(b, ABANDON, '86428642'); b.press(R); b.press(OK); b.want('Enter PIN')
    for i in range(8):
        saved = bytes(b.flash)
        pin(b, '91919191'); b.until(lambda: 'Wrong PIN' in b.screen or 'erased' in b.screen, 60000, 'answer')
        b.flash[:] = saved; b.at.count = 1; b.power_on(); b.want('Enter PIN'); b.run(300)
    b.run(130000 if 'Wait' in b.screen else 0)
    pin(b, '86428642'); b.until(lambda: 'tries left' in b.screen or 'erased' in b.screen or 'fault' in b.screen, 200000, 'answer')
    assert 'Ready' not in b.screen
    print('   restoring flash and faking the counter does not buy extra tries:', b.screen.split(' | ')[-1])

if __name__ == '__main__':
    print('1 first start'); b, w = t_first_day()
    print('2 restart'); t_restart_and_lock(b)
    print('3 signing'); b = t_known_wallet_and_signing()
    print('4 identity, tokens, power'); t_identity(b); t_tokens(b); t_off(b); t_dead_chip(b)
    print('5 wrong PINs'); t_eight_wrong(b)
    print('6 flash rollback'); t_flash_rollback()
    print('7 mistakes, then the right PIN'); t_mistakes_then_right()
