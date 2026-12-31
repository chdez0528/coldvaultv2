"""Bluetooth: loading the chip, pairing, encryption, and people in between.
Usage: test_radio.py <build/fw-dev>. The app's side is written here again from the
protocol's description in cv_ble.h, with another library."""
import hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey as X, X25519PublicKey as XP
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey as KEM
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from test_board import *
raw = lambda k: k.public_key().public_bytes_raw()
H = lambda tag, *a: hashlib.sha256(tag + b''.join(a)).digest()
h = lambda d: hashlib.sha256(d).digest()
def hkdf(salt, ikm, info, n):
    prk, t, o = hmac.new(salt, ikm, hashlib.sha256).digest(), b'', b''
    while len(o) < n: t = hmac.new(prk, t + info + bytes([len(o) // 32 + 1]), hashlib.sha256).digest(); o += t
    return o[:n]
class App:
    def __init__(self, b): self.b, self.k, self.dev, self.psk = b, X.generate(), None, bytes(32)
    def send(self, cmd, d):
        m = struct.pack('>HH', cmd, len(d)) + d; m += struct.pack('>I', zlib.crc32(m)); n = off = 0
        while off < len(m):
            h = b'\xc0\x1d\0' + bytes([n]) + (struct.pack('>H', len(m)) if n == 0 else b''); c = m[off:off + 64 - len(h)]; off += len(c); n += 1
            self.b.nrf.air((h + c).ljust(64, b'\0'))
    def recv(self, ms=20000):
        q = self.b.nrf.air_out
        def full(): return q and len(q) >= (1 if (q[0][4] << 8 | q[0][5]) <= 58 else 1 + -(-((q[0][4] << 8 | q[0][5]) - 58) // 60))
        self.b.until(lambda: full() or self.b.nrf.dropped, ms, 'answer by radio')
        if not full(): raise ConnectionError
        t = q[0][4] << 8 | q[0][5]; n = 1 if t <= 58 else 1 + -(-(t - 58) // 60); m = (q[0][6:] + b''.join(p[4:] for p in q[1:n]))[:t]; del q[:n]
        assert zlib.crc32(m[:-4]) == struct.unpack('>I', m[-4:])[0]; return m[0] << 8 | m[1], m[4:-4]
    def keys(self, e, ds, de, ct, psk, t):
        o = hkdf(t, e.exchange(XP.from_public_bytes(de)) + self.k.exchange(XP.from_public_bytes(de)) + e.exchange(XP.from_public_bytes(ds)) + self.kem.decapsulate(ct) + psk, b'ColdVault radio v2', 96)
        self.tx, self.rx, self.proof, self.ntx, self.nrx = o[:32], o[32:64], o[64:], 0, 0
    def pair1(self):
        self.e, self.n, self.kem = X.generate(), os.urandom(32), KEM.generate(); self.ek = raw(self.kem)
        self.send(0x70, b'\2' + H(b'ColdVault pair commit', raw(self.k), raw(self.e), self.n, h(self.ek))); c, r = self.recv(); assert c == 0x8070 and len(r) == 64
        self.dev, self.de = r[:32], r[32:]
    def pair2(self):
        self.a = (raw(self.k), raw(self.e), self.n, h(self.ek), self.dev, self.de); self.send(0x71, b''.join(self.a[:3]) + self.ek)
        return '%06d' % (int.from_bytes(H(b'ColdVault pair code', *self.a)[:4], 'big') % 1000000)
    def paired(self):
        c, r = self.recv(); assert c == 0x8071 and len(r) == 1088 + 32 + 48; ct = r[:1088]
        self.keys(self.e, self.dev, self.de, ct, bytes(32), H(b'ColdVault pair keys', *self.a, h(ct))); assert r[1088:1120] == self.proof
        self.psk = AESGCM(self.rx).decrypt(bytes(12), r[1120:], None); self.nrx = 1
    def resume(self):
        e = X.generate(); self.kem = KEM.generate(); ek = raw(self.kem); self.send(0x72, b'\2' + raw(self.k) + raw(e) + ek); c, r = self.recv(); assert c == 0x8072 and len(r) == 1152
        ct = r[32:1120]; self.keys(e, self.dev, r[:32], ct, self.psk, H(b'ColdVault resume keys', raw(self.k), raw(e), h(ek), self.dev, r[:32], h(ct))); assert r[1120:] == self.proof, 'the device could not prove itself'
    def seal(self, cmd, d=b''): c = struct.pack('>Q', self.ntx); self.ntx += 1; return c + AESGCM(self.tx).encrypt(bytes(4) + c, struct.pack('>H', cmd) + d, None)
    def ask(self, cmd, d=b'', wait=True):
        self.send(0x73, self.seal(cmd, d)); return self.answer() if wait else None
    def answer(self):
        c, r = self.recv(130000); assert c == 0x8073 and r[:8] == struct.pack('>Q', self.nrx); self.nrx += 1
        p = AESGCM(self.rx).decrypt(bytes(4) + r[:8], r[8:], None); return p[0] << 8 | p[1], p[2:]
def refused(f):
    try: f()
    except ConnectionError: return True
    return False
def menu(b, n): b.want('Ready'); [b.press(R) for _ in range(n)]; b.press(OK)

b = new(); factory(b); restore(b, ABANDON, '86428642')
assert b.pins.get(('A', 1)) == 0, 'the radio must be off until asked for'
menu(b, 2); b.want('Off'); b.press(OK); b.want('Preparing, keep the power on', 8000); t0 = b.ms_total
b.want('On, not connected', 900000)
img = open(f('radio/radio.bin'), 'rb').read(); assert bytes(b.nrf.flash[:len(img)]) == img and b.nrf.loads == 1
print('empty, locked Bluetooth chip opened and loaded over its debug port,', len(img), 'bytes, verified')
b.nrf.connect(); b.want('Connected'); a = App(b)
assert refused(a.pair1), 'pairing without asking on the device'
b.nrf.connect(); a.send(1, b''); assert refused(lambda: a.recv()), 'answered a message in the clear'
b.want('On, not connected'); b.press(R); b.press(OK); b.want('Pair an app'); b.want('choose Pair by Bluetooth')
b.nrf.connect(); a.pair1(); code = a.pair2(); b.want('Same code?'); assert code in b.screen, (code, b.screen)
b.press(OK, 1700); a.paired(); b.want('Paired'); b.press(OK); print('paired, both sides show', code)
stack = bytes(b.uc.mem_read(0x20030000, 0x8000)); free = next(i for i, v in enumerate(stack) if v); assert free > 4096, free; print('stack never deeper than', len(stack) - free, 'of', len(stack), 'bytes')
c, r = a.ask(1); assert c == 0x8001 and r[1] & 4
c, r = a.ask(0x10, b'\0\2\0' + PATH_ETH); assert r == b'0x9858EfFD232B4033E47d90003D41EC34EcaEda94'
to = bytes.fromhex('d8da6bf26964af9d7eed9e03e53415d37aa96045'); body = bytes.fromhex('83aa36a7' '05' '843b9aca00' '8506fc23ac00' '825208' '94') + to + bytes.fromhex('87' '2386f26fc10000' '80' 'c0')
a.ask(0x20, b'\0\2' + PATH_ETH + b'\x02' + bytes([0xC0 + len(body)]) + body, False); b.want('You are sending')
b.until(lambda: b.usb.mounted, 5000, 'USB'); c, r = b.ask(0x10, b'\0\2\0' + PATH_ETH); assert c == 0xFFFF, 'USB may not disturb a request made by radio'
for _ in range(3): b.press(R)
b.want('Sign?'); b.press(OK, 1800); c, r = a.answer(); assert c == 0x8020 and len(r) == 65; b.want('Signed'); b.press(OK); print('payment signed over the encrypted link, still only with the buttons')
assert a.ask(0x3F)[0] == 0xFFFF and a.ask(0x13, bytes(64))[0] == 0xFFFF; print('firmware updates and certificates only by cable')
m = a.seal(1); a.send(0x73, m); a.answer(); a.send(0x73, m); assert refused(a.recv); print('a repeated message ends the connection')
b.nrf.connect(); a.resume(); m = bytearray(a.seal(1)); m[12] ^= 1; a.send(0x73, bytes(m)); assert refused(a.recv); print('a changed message ends the connection')
b.nrf.connect(); x = App(b); x.dev = a.dev; assert refused(x.resume), 'an unknown app got in'
b.nrf.connect(); x.k = a.k
try: x.resume(); raise SystemExit('got in without the resume secret')
except AssertionError as e: assert 'prove itself' in str(e)
x.send(0x73, x.seal(1)); assert refused(x.recv); print('someone with the app\'s X25519 key but not the resume secret gets nothing')
b.nrf.connect(); a.send(0x72, b'\1' + raw(a.k) + raw(X.generate())); assert refused(a.recv); print('the older opening without ML-KEM is refused')
b.nrf.connect(); a.send(0x72, b'\2' + raw(a.k) + raw(X.generate()) + b'\xff' * 1184); assert refused(a.recv); print('a malformed ML-KEM key is refused')
# a man in the middle: he cannot learn the app's keys first, and his own give another code
menu(b, 2); b.press(R); b.press(OK); b.want('choose Pair'); b.nrf.connect(); mim = App(b); mim.pair1()
mim.send(0x71, raw(a.k) + raw(mim.e) + mim.n + mim.ek); assert refused(mim.recv)
b.press(L, 1100); b.want('Paired apps: 1'); b.press(OK) if 'Pair an app' not in b.screen else None
b.press(L, 1100); b.want('Ready'); menu(b, 2); b.press(R); b.press(OK); b.want('choose Pair'); b.nrf.connect(); mim.pair1(); mim.send(0x71, raw(mim.k) + raw(mim.e) + mim.n + raw(KEM.generate())); assert refused(mim.recv); print('keys changed after the commitment are refused')
b.press(L, 1100); b.want('Paired apps: 1'); b.press(OK) if 'Pair an app' not in b.screen else None
b.press(L, 1100); b.want('Ready'); menu(b, 2); b.press(R); b.press(OK); b.want('choose Pair'); b.nrf.connect(); mim.pair1(); mim.pair2(); b.want('Same code?'); b.press(L, 1100); b.want('Not paired'); b.press(OK); b.want('Paired apps: 1'); print('code marked as different: nothing stored')
b.press(L, 1100); b.want('Ready')
flash, ram = bytes(b.flash), None
b.nrf.connect(); a.resume(); assert a.ask(1)[0] == 0x8001; b.press(R, 2200); b.run(300); assert b.pins['A', 1] == 0 and not b.nrf.power; print('switching off cuts the radio\'s power')
b.press(R, 2300); unlock(b, '86428642'); menu(b, 2); b.want('Off'); b.press(OK); b.want('On, not connected', 8000); assert b.nrf.loads == 1; b.nrf.connect(); a.resume(); assert a.ask(1)[1][1] & 4; print('pairing survives, the program is not loaded again')
b.press(R); b.press(R); b.press(OK); b.want('Forget all?'); b.press(OK, 1700); b.want('Paired apps: 0'); b.run(200); b.nrf.connect() if b.nrf.state == 1 else None; assert refused(a.resume); print('forgotten apps cannot come back')
b.press(OK) if 'Turn on' not in b.screen else None; b.want('Off'); b.nrf.switch = False; b.press(OK); b.want('Slide the Bluetooth switch on', 20000); assert b.pins['A', 1] == 0; print('switch on the board off: the screen says so')
