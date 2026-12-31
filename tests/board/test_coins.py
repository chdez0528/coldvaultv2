"""One payment per coin of tests/vectors.txt on the real ARM image: address, screens, signature. Usage: test_coins.py <build/fw-dev> [part/parts]"""
import sys
part, parts = map(int, (sys.argv.pop() if len(sys.argv) > 2 else '1/1').split('/'))
from test_board import *
lines = [l.rstrip('\n').split(' ', 7) for l in open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'vectors.txt'))]
jobs, prevs = {}, []
for l in lines:
    if l[0] == 'prev': prevs.append((int(l[1]), bytes.fromhex(l[2]))); continue
    jobs[int(l[0])] = (l, prevs); prevs = []                               # the last payment of each coin
b = new(); factory(b); restore(b, ABANDON, '86428642'); b.until(lambda: b.usb.mounted, 5000, 'USB'); n = 0
for coin in sorted(jobs)[part - 1::parts]:
    (_, path, addr, req, sig, pay, *text), pv = jobs[coin]
    p = [int(x) for x in path.split('/')]; id = struct.pack('>H', coin); req = bytes.fromhex(req)
    enc = lambda p: struct.pack('>B%dI' % len(p), len(p), *p)
    c, r = b.ask(0x10, id + b'\0' + enc(p + [0, 0] if pv else p)); assert (c, r) == (0x8010, addr.encode()), (coin, c, r)
    for i, (vout, tx) in enumerate(pv): assert prev(b, tx, vout, i == 0)[0] == 0x8021
    want = ' '.join(text).split('|')
    b.send(0x20, id + enc(p) + req); b.want('sending'); seen = ''
    for _ in range(12):
        seen += ' ' + b.screen
        if 'Sign?' in b.screen: break
        b.press(R)
    assert 'Sign?' in seen and want[1].lstrip('- ').split(' ')[0] in seen, (coin, seen)
    b.press(OK, 1800); c, r = b.recv(); assert c == 0x8020, (coin, c, r)
    if coin != 24: assert bytes.fromhex(sig) in r, (coin, r.hex())       # Kaspa signatures hold randomness
    if pay != '-': assert r.endswith(bytes.fromhex(pay)), (coin, r.hex())
    b.want('Signed'); b.press(OK); b.want('Ready'); n += 1; print('  ', coin, addr, flush=True)
print(n, 'coins: same address, payment and signature as the networks\' own software')
