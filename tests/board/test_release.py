"""A customer build: sealing, and what sealing prevents. Usage: test_release.py <build/fw-release> <build/fw-dev>"""
from test_board import *
from board import PowerCut
def plain(b):
    """What somebody with wires on the SE050 gets without its keys."""
    b.se.reset(); b.se.apdu(bytes.fromhex('00A4040010A0000003965453000000010300000000' + '00')); r = b.se.apdu(bytes.fromhex('800400490441020008')); b.se.reset(); return r[-2:]
# The swapped flash bank would start other code than ours: such a chip must not be sealed
b = new(); b.optr |= 1 << 20; b.want('Factory setup', 3000); b.press(OK, 3300); b.want('Seal device', 60000); b.press(OK, 5300); b.want('Sealing failed', 60000)
assert b.optr & 0xFF == 0xAA; print('swapped banks: not sealed')
# Power cut right after the SE050 learnt to refuse plain commands
b = new(); b.want('Factory setup', 3000)
def cut(): b.se.cut_after_required = None; b.dead = PowerCut(); b.uc.emu_stop()
b.se.cut_after_required = cut
try: b.press(OK, 3300); b.want('Seal device', 60000); raise SystemExit('no cut')
except PowerCut: pass
b.power_on(); b.want('Seal device', 60000); assert b.se.required; print('power cut in between: goes on')
# A chip that says yes and does nothing: believed only if it then refuses
b = new(); b.se.liar = True; b.want('Factory setup', 3000); b.press(OK, 3300); b.want('without its channel', 60000); print('a chip that still answers in the clear: stopped')

b = new(); b.start_at = 0x0BF9007F; assert plain(b) == b'\x90\0'; b.want('Factory setup', 3000); b.press(OK, 3300); b.want('Seal device', 60000)
assert b.se.required and plain(b) != b'\x90\0', 'the SE050 must refuse plain commands'; print('SE050: nothing without its channel')
b.power_on(); b.want('Seal device', 60000)
assert not b.sealed and b.optr & 0xFF == 0xAA
b.press(OK, 5300); b.want('New wallet', 60000)
assert b.optr & 0xFF == 0xCC, hex(b.optr); assert not b.optr & 1 << 26 and b.optr & 1 << 27, 'BOOT0 button must be ignored'
assert [i for i in range(256) if b.protected(i * 0x2000)] == list(range(8)) and not b.wrp >> 31 & 1
assert b.optr ^ 0x1FEFF8AA in ((0xAA ^ 0xCC) | 1 << 26, (0xAA ^ 0xCC) | 1 << 26 | 1 << 27), hex(b.optr)
assert b.start_at & ~0x7F == 0x08000000, 'the start address must be ours'
assert not b.may(0x08010000, 'w') and b.may(0x08012400, 'x') and b.may(0x080F0000, 'w') and not b.may(0x080F0000, 'x') and not b.may(0x08100000, 'x') and not b.may(0x20000000, 'x')
assert 'DEVELOPMENT' not in b.screen
b.power_on(); b.want('New wallet', 5000); print('sealed once, starts normally after')
dev = open(os.path.join(only[0], f'azael-{V}-factory.bin'), 'rb').read()
b.flash[0x10000:len(dev)] = dev[0x10000:]; b.power_on(); b.want('No valid firmware', 3000); print('development firmware does not run on a customer unit')
