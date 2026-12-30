"""The nRF52840 as the main chip sees it: its debug port, bit by bit, its flash,
and its serial line. The radio itself is not modelled: air() is what a computer
connected by Bluetooth would send and receive."""
import struct
def crc(d):
    c = 0xFFFF
    for b in d:
        c ^= b << 8
        for _ in range(8): c = (c << 1 ^ 0x1021 if c & 0x8000 else c << 1) & 0xFFFF
    return struct.pack('>H', c)
def slip(t, d=b''):
    f = bytes([t]) + d; f += crc(f)
    return b'\xc0' + f.replace(b'\xdb', b'\xdb\xdd').replace(b'\xc0', b'\xdb\xdc') + b'\xc0'

class Radio:
    def __init__(self, switch=True, locked=True, flash=None):
        self.switch, self.locked = switch, locked           # SW4 on the board; new silicon arrives locked
        self.flash = flash or bytearray(b'\xff' * 0x100000); self.loads = 0
        self.power = False; self.off()
    def off(self):
        self.rx, self.line, self.air_out, self.state, self.t, self.said = bytearray(), bytearray(), [], 0, 0, False
        self.on_line, self.halted, self.ones, self.bits, self.n, self.phase = False, False, 0, 0, 0, 'reset'
        self.out, self.sel, self.tar, self.csw, self.rdbuff, self.cfg, self.ctrl, self.erase_req, self.busy = [], 0, 0, 0, 0, 0, 0, 0, 0
    def set_power(self, v):
        v = bool(v and self.switch)
        if v != self.power: self.power = v; self.off()
    # ---------------------------------------------------------------- debug port
    def dio(self): return self.out[0] if self.out else 1
    def rise(self, host):
        """One rising clock edge. host is the level the main chip drives, or None if it lets go."""
        if not self.power: return
        if host == 1:
            self.ones += 1
            if self.ones >= 50: self.on_line, self.phase, self.n, self.out = True, 'idle', 0, []
        elif host == 0: self.ones = 0
        p = self.phase
        if p == 'idle':
            if host == 1 and self.ones < 50: self.bits, self.n, self.phase = 1, 1, 'req'
        elif p == 'req':
            self.bits |= (host or 0) << self.n; self.n += 1
            if self.n == 8:
                r = self.bits; q = r >> 1 & 15
                if r >> 7 != 1 or r >> 6 & 1 or (r >> 5 & 1) != bin(q).count('1') % 2: self.phase = 'idle'; return
                self.ap, self.rd, self.a = q & 1, q >> 1 & 1, q & 12; self.phase = 'turn'
        elif p == 'turn':
            if self.busy > 0: self.busy -= 1; self.out, self.phase = [0, 1, 0], 'wait'; return
            self.out = [1, 0, 0]
            if self.rd:
                v = self.read(); self.out += [v >> i & 1 for i in range(32)] + [bin(v).count('1') & 1]; self.phase = 'send'
            else: self.phase = 'ack'
        elif p in ('send', 'wait'):
            self.out.pop(0)
            if not self.out: self.phase = 'turn_back'
        elif p == 'ack':
            self.out.pop(0)
            if not self.out: self.phase = 'turn_write'
        elif p == 'turn_back': self.phase = 'idle'; self.ones = 0
        elif p == 'turn_write': self.phase, self.bits, self.n = 'data', 0, 0
        elif p == 'data':
            self.bits |= (host or 0) << self.n; self.n += 1
            if self.n == 33:
                v = self.bits & 0xFFFFFFFF; assert bin(v).count('1') & 1 == self.bits >> 32, 'SWD parity'
                self.phase = 'idle'; self.ones = 0; self.write(v)
    def read(self):
        if not self.ap: return {0: 0x2BA01477, 4: 0xF0000000 if self.ctrl else 0, 12: self.rdbuff}.get(self.a, 0)
        old, ap = self.rdbuff, self.sel >> 24
        if ap == 1: self.rdbuff = {12: 0 if self.locked else 1, 8: 0, 4: self.erase_req}.get(self.a, 0)
        elif self.a == 12: self.rdbuff = self.mem_read(self.tar); self.step()
        return old
    def write(self, v):
        if not self.ap:
            if self.a == 8: self.sel = v
            if self.a == 4: self.ctrl = v
            return
        if self.sel >> 24 == 1:
            if self.a == 4:
                self.erase_req = v & 1
                if v & 1: self.flash[:] = b'\xff' * len(self.flash)
            if self.a == 0 and v == 0 and self.flash[0] == 0xFF: self.locked = False
            return
        if self.a == 0: self.csw = v
        elif self.a == 4: self.tar = v
        elif self.a == 12: self.mem_write(self.tar, v); self.step()
    def step(self):
        if self.csw >> 4 & 3 == 1: self.tar = self.tar & ~0x3FF | (self.tar + 4) & 0x3FF
    def mem_read(self, a):
        assert not self.locked, 'memory read on a locked chip'
        if a == 0x4001E400: return 1
        return struct.unpack_from('<I', self.flash, a)[0] if a < len(self.flash) else 0
    def mem_write(self, a, v):
        assert not self.locked, 'memory write on a locked chip'
        if a == 0xE000EDF0: self.halted = v == 0xA05F0003
        elif a == 0x4001E504: self.cfg = v
        elif a == 0x4001E50C and v == 1: assert self.cfg == 2 and self.halted; self.flash[:] = b'\xff' * len(self.flash); self.loads += 1; self.busy = 3
        elif a < len(self.flash):
            assert self.cfg == 1 and self.flash[a:a + 4] == b'\xff' * 4, 'flash write without erase'
            struct.pack_into('<I', self.flash, a, v); self.busy = 1 if a % 64 == 0 else 0
    # --------------------------------------------------------------- the program
    def ms(self, uart_on):
        if not self.power: return
        self.t += 1
        if self.t == 60 and uart_on and struct.unpack_from('<I', self.flash, 0)[0] == 0x20040000 and not self.halted: self.ready()
    def ready(self): self.said = True; self.rx += slip(0x20, bytes(self.flash[0x200:0x208]) + bytes([self.state]))
    def from_main(self, c):
        self.line.append(c)
        if c != 0xC0: return
        f, self.line = bytes(self.line[:-1]), bytearray()
        if not f or not self.said: return
        f = f.replace(b'\xdb\xdc', b'\xc0').replace(b'\xdb\xdd', b'\xdb'); assert crc(f[:-2]) == f[-2:], 'line CRC'
        t, d = f[0], f[1:-2]
        if t == 0x10: self.set(1)
        elif t == 0x12 and self.state == 2: self.dropped = True; self.set(1)
        elif t == 1: assert len(d) == 64; self.air_out.append(d)
    dropped = False
    def set(self, s): self.state = s; self.rx += slip(0x21, bytes([s]))
    def connect(self): assert self.state == 1; self.dropped = False; self.air_out.clear(); self.set(2)
    def air(self, pkt): self.rx += slip(1, pkt)
