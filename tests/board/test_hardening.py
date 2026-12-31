"""The alarm, the sealed secret and passphrase wallets. Usage: test_hardening.py <build/fw-dev>"""
from test_board import *
SETS = ['abcdefghijklmnopqrstuvwxyz', 'ABCDEFGHIJKLMNOPQRSTUVWXYZ', '0123456789', '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~']
def go(b, i, n):
    for _ in range(min(i, n - i)): b.press(R if i <= n - i else L)
    b.press(OK)
def type_pass(b, text):
    s = 0
    for c in text:
        want = s if c == ' ' else next(i for i, x in enumerate(SETS) if c in x)
        n = len(SETS[s]) + 4
        if want != s: go(b, len(SETS[s]) + want - (want > s), n); s = want; n = len(SETS[s]) + 4
        go(b, n - 1 if c == ' ' else SETS[s].index(c), n)
def open_pass(b):
    for _ in range(3): b.press(R)
    b.press(OK)
def eth(b): return b.ask(0x10, b'\0\2\0' + PATH_ETH)
def address(phrase, extra):
    """Hash of the first Bitcoin key, worked out here with hashlib and cryptography only."""
    from cryptography.hazmat.primitives.asymmetric import ec
    import hmac
    N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    I = hmac.new(b'Bitcoin seed', hashlib.pbkdf2_hmac('sha512', phrase.encode(), b'mnemonic' + extra.encode(), 2048), hashlib.sha512).digest()
    pub = lambda k: ec.derive_private_key(k, ec.SECP256K1()).public_key().public_numbers()
    k, c = int.from_bytes(I[:32], 'big'), I[32:]
    for x in (0x80000054, 0x80000000, 0x80000000, 0, 0):
        p = pub(k); d = b'\0' + k.to_bytes(32, 'big') if x >> 31 else bytes([2 + p.y % 2]) + p.x.to_bytes(32, 'big')
        I = hmac.new(c, d + struct.pack('>I', x), hashlib.sha512).digest(); k, c = (int.from_bytes(I[:32], 'big') + k) % N, I[32:]
    p = pub(k); return h160(bytes([2 + p.y % 2]) + p.x.to_bytes(32, 'big')).hex()
def btc(b):
    r = b.ask(0x10, b'\0\1\0' + struct.pack('>B5I', 5, 0x80000054, 0x80000000, 0x80000000, 0, 0))[1].decode()
    A = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'; v = 0
    for ch in r[4:-6]: v = v << 5 | A.index(ch)
    return v.to_bytes(20, 'big').hex()

b = new(); factory(b); restore(b, ABANDON, '86428642'); b.until(lambda: b.usb.mounted, 5000, 'USB')
plain, normal = eth(b)[1], btc(b); assert normal == address(' '.join(ABANDON), '')

# ---- passphrase
SECRET = 'a Z9~'
open_pass(b); b.want('Passphrase 0/50')
assert b.ask(1)[1][1] & 4 == 0 and eth(b)[0] == 0xFFFF, 'between two wallets nothing is given out'
type_pass(b, SECRET); b.want('Passphrase 5/50'); b.press(OK, 1700); b.want('Is this right?')
assert [t for t in b.texts if len(t) == 1] == ['a', 'Z', '9', '~'], b.texts
b.press(L, 1000); b.want('Passphrase 5/50'); b.press(L, 1000); b.want('Passphrase 4/50'); go(b, SETS[3].index('~'), len(SETS[3]) + 4); b.press(OK, 1700); b.want('Is this right?')
assert [t for t in b.texts if len(t) == 1] == ['a', 'Z', '9', '~'], b.texts
b.press(OK, 1700); b.want('Wallet code', 60000); code = b.texts[2]; assert len(code) == 9, b.texts
b.press(OK); b.want('Passphrase wallet'); assert b.ask(1)[1][1] & 4
hidden = btc(b); assert hidden == address(' '.join(ABANDON), SECRET), 'not the standard passphrase wallet'
ram = bytes(b.uc.mem_read(0x20000000, 0x40000))
s2 = hashlib.pbkdf2_hmac('sha512', ' '.join(ABANDON).encode(), b'mnemonic' + SECRET.encode(), 2048)
assert SECRET.encode() not in ram and s2[:16] not in ram and s2[32:48] not in ram and b'abandon abandon' not in ram
open_pass(b); b.want('Already open'); b.press(OK); b.want('Passphrase wallet')
b.press(R); b.press(OK); unlock(b, '86428642'); b.want('Ready', 60000); assert btc(b) == normal
open_pass(b); type_pass(b, SECRET); b.press(OK, 1700); b.want('Is this right?'); b.press(OK, 1700); b.want('Wallet code', 60000); assert b.texts[2] == code
b.press(OK); b.want('Passphrase wallet'); b.press(R); b.press(OK); b.want('Enter PIN')
assert SECRET.encode() not in bytes(b.flash) and s2[:16] not in bytes(b.flash)
print('   passphrase: standard wallet, same code twice, nothing left in memory, lock returns to the normal wallet')

# ---- left alone while typing
unlock(b, '86428642'); b.want('Ready', 60000); open_pass(b); type_pass(b, 'abcab'); b.run(290000); assert 'Passphrase 5/50' in b.screen
b.run(20000); b.want('Enter PIN'); assert b'abcab' not in bytes(b.uc.mem_read(0x20000000, 0x40000)); print('   forgotten while typing: locked and cleared')

# ---- alarm
def locked_restart(why):
    n = len(b.trace); b.until(lambda: len(b.trace) > n, 5, 'restart'); b.want(why, 5000)
vault = bytes(b.flash[0xF0000:0xF4000])
for n, why in ((1, 'abnormal supply voltage'), (2, 'too hot or too cold'), (9, 'a fault in the main chip')):
    unlock(b, '86428642'); b.want('Ready', 60000); v = bytes(b.flash[0xF0000:0xF4000]); assert any(b.tamp.get(0x100 + 4 * i) for i in range(8)), 'session key not in the alarm registers'
    assert b.alarm(n), 'alarm not armed'; locked_restart(why); b.press(OK); b.want('Enter PIN')
    assert bytes(b.flash[0xF0000:0xF4000]) == v and not any(b.tamp.get(0x100 + 4 * i) for i in range(8)) and not b.tamp.get(0x30)
    assert not b.alarm(n), 'armed again before an unlock: could restart forever'
unlock(b, '86428642'); b.want('Ready', 60000); b.until(lambda: b.usb.mounted, 5000, 'USB'); assert eth(b)[1] == plain
b.power_on(); b.want('Enter PIN', 5000); assert 'alarm' not in b.screen and b.alarm(2), 'armed from the start'; locked_restart('too hot or too cold'); b.press(OK); b.want('Enter PIN')
b.power_on(); b.want('Enter PIN', 5000); assert b.alarm(1, brownout=True); b.run(3000); b.want('Enter PIN'); assert 'alarm' not in b.screen
print('   alarm: locked, restarted, reason shown, wallet kept, no endless restarts, a flat battery is no alarm')

# ---- a bootloader from before 1.4 leaves no note for the app
b.power_on(); b.until(lambda: b._in_app(), 5000, 'app'); b.uc.mem_write(0x2000000C, bytes(4)); unlock(b, '86428642'); b.want('Ready', 60000); assert not b.tamp.get(0), 'armed without a bootloader that can clear it'
b.until(lambda: b.usb.mounted, 5000, 'USB'); assert eth(b)[1] == plain; print('   older bootloader: works, alarm stays off')
