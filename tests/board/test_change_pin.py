"""Changing the PIN, and the power going at every step of it. Usage: test_change_pin.py <build/fw-dev> [use | 1/4 | 2/4 | ...]
"use" is everything but the power cuts, "1/4" the first quarter of those, to run them side by side."""
import copy
from test_board import *
OLD, NEW = '86427539', '50917326'
def begin(b, now=OLD):
    b.want('Ready')
    for _ in range(4): b.press(R)
    b.press(OK); b.want('Current PIN'); pin(b, now)
def finish(b): b.want('New PIN', 60000); pin(b, NEW); b.want('Repeat PIN'); pin(b, NEW)
def eth(b): b.until(lambda: b.usb.mounted, 5000, 'USB'); return b.ask(0x10, b'\0\2\0' + PATH_ETH)
def files(b): return [k for k, o in b.se.obj.items() if o['kind'] == 'file']
def opens(b, code):
    b.want('Enter PIN'); b.run(300); pin(b, code); b.until(lambda: 'Ready' in b.screen or 'Wrong PIN' in b.screen or 'fault' in b.screen, 60000, 'an answer')
    assert 'fault' not in b.screen, b.screen; return 'Ready' in b.screen
b = new(); factory(b); restore(b, ABANDON, OLD); address = eth(b); assert address[0] == 0x8010
base = bytes(b.flash), copy.deepcopy(b.se), copy.deepcopy(b.at)
def fresh():
    b.flash[:] = base[0]; b.se, b.at = copy.deepcopy(base[1]), copy.deepcopy(base[2]); b.keys = set(); b.dead = None; b.power_on(); unlock(b, OLD); b.want('Ready', 60000)

def t_use():
    begin(b); b.want('New PIN', 60000); assert eth(b)[0] == 0xFFFF and b.ask(1)[1][1] & 4 == 0, 'nothing is given out meanwhile'
    pin(b, '11111111'); b.want('Too easy'); pin(b, NEW); b.want('Repeat PIN'); pin(b, NEW[:-1] + '7'); b.want('did not match', 60000)
    b.press(L, 1000); b.want('Ready'); assert eth(b) == address; print('   given up half way: old PIN stays')
    begin(b); finish(b); b.want('PIN changed', 60000); b.press(OK); b.want('Ready'); assert eth(b) == address and len(files(b)) == 2
    ram = bytes(b.uc.mem_read(0x20000000, 0x40000)); assert not any(p.encode() in ram or bytes(map(int, p)) in ram for p in (OLD, NEW)), 'a PIN is still in memory'
    b.press(R); b.press(OK); assert not opens(b, OLD); b.run(1500); assert opens(b, NEW) and eth(b) == address
    b.power_on(); assert opens(b, NEW) and eth(b) == address; print('   changed: only the new PIN opens, same wallet, one encrypted seed')
    begin(b, OLD); b.want('Wrong PIN. 7 tries left.', 60000); b.want('Enter PIN'); b.run(1500); assert opens(b, NEW); print('   a wrong current PIN locks the device and costs a try')
    begin(b, NEW); b.want('New PIN', 60000); b.run(290000); assert 'New PIN' in b.screen; b.run(20000); b.want('Enter PIN'); assert opens(b, NEW); print('   left alone: locks')

def after_cut(what, again):
    b.se.on_file = b.se.on_delete = None; b.cut_at_write = None; b.keys = set(); b.power_on()
    new_ = opens(b, NEW)
    if not new_: b.run(1500); assert opens(b, OLD), f'{what}: neither PIN opens the wallet'
    assert eth(b) == address, what
    if new_: assert len(files(b)) == 2, (what, files(b))
    if again:                                     # whichever it is, it can be changed again, and then nothing is left over
        begin(b, NEW if new_ else OLD); b.want('New PIN', 60000); pin(b, '73058264'); b.want('Repeat PIN'); pin(b, '73058264'); b.want('PIN changed', 60000); b.press(OK)
        assert eth(b) == address and len(files(b)) == 2, (what, files(b))
    return new_

def cut_run(what, arm, again):
    fresh(); begin(b); b.want('New PIN', 60000); pin(b, NEW); b.want('Repeat PIN'); arm()
    try: pin(b, NEW); b.want('PIN changed', 60000); cut = False
    except PowerCut: cut = True
    r = after_cut(what, again); print(f'   {what}: ' + ('' if cut else 'no cut, ') + ('new' if r else 'old') + ' PIN opens', flush=True); return r

def chip_cut(hook, nth):
    left = [nth]
    def cut(oid, done):
        if left[0] == 0: b.dead = PowerCut()
        left[0] -= 1
    r = cut_run(f'SE050 {"stores" if hook == "on_file" else "erases"} file {nth // 2 + 1}, {"after" if nth % 2 else "before"}', lambda: setattr(b.se, hook, cut), True)
    assert r == (hook == 'on_delete'), 'the new PIN must count exactly from the moment the record is saved'

def flash_cut(n):
    def arm(): b.writes = 0; b.cut_at_write = n
    r = cut_run(f'flash write {n}', arm, False); assert r == (n > 16), 'the record takes 16 writes'

CUTS = [(chip_cut, h, n) for h in ('on_file', 'on_delete') for n in range(4)] + [(flash_cut, n) for n in (1, 8, 15, 16, 17, 24, 32, 33, 40)]
def t_cuts(k=0, m=1):
    for c in CUTS[k::m]: c[0](*c[1:])

if __name__ == '__main__':
    if not only or only[0] == 'use': t_use()
    if not only: t_cuts()
    elif '/' in only[0]: k, m = map(int, only[0].split('/')); t_cuts(k - 1, m)
