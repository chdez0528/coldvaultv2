"""The two steps of a new board's first start: alarm off, then the full build over the update screen.
Usage: test_first_start.py <build with ALARM=off> <normal build>"""
import sys; full = sys.argv.pop()
from test_update import *
b = new(); factory(b); b.want('ALARM OFF', 5000); restore(b, ABANDON, '86428642')
assert not b.alarm(1) and not b.alarm(2) and not b.alarm(9) and not b.tamp.get(0), 'the alarm must be off'
b.until(lambda: b.usb.mounted, 5000, 'USB'); a = b.ask(0x10, b'\0\2\0' + PATH_ETH)[1]
b.power_on(); unlock(b, '86428642'); b.want('Ready', 60000); print('   alarm off: wallet works, and nothing is armed')
bootmode(b); c, r = push(b, open(os.path.join(full, os.path.basename(f(f'coldvault-{V}.cvf'))), 'rb').read()); assert c == 0x8042, r
b.want('Enter PIN', 60000); unlock(b, '86428642'); b.want('Ready', 60000); b.until(lambda: b.usb.mounted, 5000, 'USB')
assert b.ask(0x10, b'\0\2\0' + PATH_ETH)[1] == a and b.tamp.get(0), 'the full build must arm the alarm'
print('   full build installed over it: same wallet, alarm on')
