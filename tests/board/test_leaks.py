"""Looks for secrets where they must not be. Usage: test_leaks.py <build/fw-dev>"""
import hmac
from test_board import *
def h512(k, d): return hmac.new(k, d, hashlib.sha512).digest()
seed = hashlib.pbkdf2_hmac('sha512', ' '.join(ABANDON).encode(), b'mnemonic', 2048)
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
i = h512(b'ed25519 seed', seed); solk = i[:32]
for x in (0x8000002C, 0x800001F5, 0x80000000, 0x80000000): i = h512(i[32:], b'\0' + i[:32] + struct.pack('>I', x)); solk = i[:32]
m = h512(b'Bitcoin seed', seed)
b = new(); wire = {'SE050': b'', 'ATECC': b''}
def tap(c, name):
    w, r = c.write, c.read
    def W(d): wire[name] += bytes(d); return w(d)
    def R_(n): x = r(n); wire[name] += x or b''; return x
    c.write, c.read = W, R_
tap(b.se, 'SE050'); tap(b.at, 'ATECC')
factory(b); restore(b, ABANDON, '86428642')
def ram(): return bytes(b.uc.mem_read(0x20000000, 0x40000))
file = [o['v'] for o in b.se.obj.values() if o['kind'] == 'file'][0]; box = [o['v'] for o in b.se.obj.values() if o['kind'] == 'file'][1]; pinv = [o['v'] for o in b.se.obj.values() if o['kind'] == 'pin'][0]
secrets = {'seed': seed, 'half seed': seed[:16], 'words': b'abandon abandon', 'last words': b'abandon about', 'PIN text': b'86428642\0', 'PIN digits': b'\x08\x06\x04\x02', 'BIP32 master key': m[:32],
           'Solana key': solk, 'SE050 secret': file, 'encrypted seed': box[12:44], 'SE050 PIN value': pinv}
# The PIN key, as anyone holding a copy of the flash and the right PIN would work it out.
rec = next(bytes(b.flash[a + 32:a + 256]) for a in range(0xF0000, 0xF4000, 256) if bytes(b.flash[a:a + 4]) == b'CVR1')
version, iters = struct.unpack('<II', rec[:8]); assert version == 3 and struct.unpack('<III', rec[48:60]) == (1, 0, 0) and not any(rec[92:208]), 'the flash must not hold the encrypted seed'
secrets['PIN key'] = hashlib.pbkdf2_hmac('sha512', b'86428642', rec[16:48], iters, 32)
assert hmac.new(secrets['PIN key'], b'ColdVault-SE050-PIN-v1', hashlib.sha256).digest()[:16] == pinv, 'not the key the device uses'
def find(where, skip=()): return [k for k, v in secrets.items() if k not in skip and v in where]
b.until(lambda: b.usb.mounted, 5000, 'USB'); b.ask(0x10, b'\0\2\0' + PATH_ETH); b.ask(0x10, b'\0\3\0' + PATH_SOL)
print('unlocked, RAM holds:', find(ram())); assert not find(ram()), find(ram())
b.press(R); b.press(OK); b.want('Enter PIN'); b.run(200); print('locked, RAM holds:', find(ram())); assert not find(ram())
unlock(b, '86428642'); b.want('Ready', 60000); assert not find(ram()), find(ram())
flash = bytes(b.flash); assert not find(flash, ('words',)) and b'abandon abandon' not in flash[0xF0000:0x100000]
for n, w in wire.items(): assert not find(w), (n, find(w)); print(n, 'wires,', len(w), 'bytes: no secret in the clear')
assert b.at.slot0 in wire['ATECC']; print('ATECC key crosses its bus once, during factory setup only:', wire['ATECC'].count(b.at.slot0))
assert not find(b''.join(b.usb.inn))
