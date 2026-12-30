"""A customer build: sealing, and what sealing prevents. Usage: test_release.py <build/fw-release> <build/fw-dev>"""
from test_board import *
b = new(); b.want('Factory setup', 3000); b.press(OK, 3300); b.want('Seal device', 60000)
assert not b.sealed and b.optr & 0xFF == 0xAA
b.press(OK, 5300); b.want('New wallet', 60000)
assert b.optr & 0xFF == 0xCC, hex(b.optr); assert not b.optr & 1 << 26 and b.optr & 1 << 27, 'BOOT0 button must be ignored'
assert [i for i in range(256) if b.protected(i * 0x2000)] == list(range(8)) and not b.wrp >> 31 & 1
assert b.optr ^ 0x1FEFF8AA in ((0xAA ^ 0xCC) | 1 << 26, (0xAA ^ 0xCC) | 1 << 26 | 1 << 27), hex(b.optr)
assert 'DEVELOPMENT' not in b.screen
b.power_on(); b.want('New wallet', 5000); print('sealed once, starts normally after')
dev = open(os.path.join(only[0], 'coldvault-1.0.0-factory.bin'), 'rb').read()
b.flash[0x10000:len(dev)] = dev[0x10000:]; b.power_on(); b.want('No valid firmware', 3000); print('development firmware does not run on a customer unit')
