"""Runs the real ARM images (bootloader and app) on a modelled Azael board."""
import ctypes, os, random, struct, subprocess, zlib
from unicorn import *
from unicorn.arm_const import *
from unicorn.unicorn_py3.unicorn import uclib
from chips import SE050, ATECC
from radio import Radio

RCC, PWR, FLASHR, RNG, I2C1, I2C2, SPI1, ICACHE, EXTI, OTG, CRS = (0x46020C00, 0x46020800, 0x40022000, 0x420C0800, 0x40005400,
    0x40005800, 0x40013000, 0x40030400, 0x46022000, 0x42040000, 0x40006000)
USART2, GPIOH, TAMP = 0x40004400, 0x42021C00, 0x46007C00
GPIO = {0x42020000 + 0x400 * i: 'ABCDEFGH'[i] for i in range(8)}

HERE = os.path.dirname(os.path.abspath(__file__))
def _tick():
    so = os.path.join(HERE, '..', '..', 'build', 'tick.so'); os.makedirs(os.path.dirname(so), exist_ok=True)
    subprocess.run(['cc', '-shared', '-fPIC', '-O2', '-I' + os.environ['UNICORN_INC'], os.path.join(HERE, 'tick.c'), '-o', so, uclib._name], check=True)
    return ctypes.CDLL(so)
TICK = _tick(); LEFT = ctypes.c_int.in_dll(TICK, 'cv_left')
BLOCKS_PER_MS = 25000

def symbols(elf):
    o = subprocess.run(['llvm-nm', elf], capture_output=True, text=True, check=True).stdout
    return {l.split()[2]: int(l.split()[0], 16) & ~1 for l in o.splitlines() if len(l.split()) == 3}

class PowerCut(Exception): pass

class Board:
    def __init__(self, image, boot_elf, app_elf, fast_lcd=True):
        self.flash = bytearray(b'\xff' * 0x200000); self.flash[:len(image)] = image
        self.optr, self.wrp, self.sealed = 0x1FEFF8AA, 0xFF80FF7F & 0xFFFFFFFF, False
        self.start_at = 0x0800007F                              # NSBOOTADD0R
        self.se, self.at = SE050(), ATECC()
        self.keys, self.vbus = set(), True
        self.sym = {'boot': symbols(boot_elf), 'app': symbols(app_elf)}
        self.fast, self.ram, self.trace, self.ms_total = fast_lcd, None, [], 0
        self.usb_rx, self.cut_at_write, self.writes, self.host = [], None, 0, None
        self.stops = 0; self.nrf = Radio(); self.tamp, self.brownout = {}, False
        self.power_on()

    # ------------------------------------------------------------ lifecycle
    def power_on(self, keep_ram=False):
        self.pins = {}; self.nrf.set_power(False)
        if not keep_ram: self.tamp = {}                       # the alarm unit survives a restart, not a power cut
        self.uc = u = Uc(UC_ARCH_ARM, UC_MODE_THUMB | UC_MODE_MCLASS)
        u.ctl_set_cpu_model(UC_CPU_ARM_CORTEX_M33)
        ram = self.ram if keep_ram and self.ram else os.urandom(0xC0000)
        u.mem_map(0x08000000, 0x200000); u.mem_write(0x08000000, bytes(self.flash))
        u.mem_map(0x20000000, 0xC0000); u.mem_write(0x20000000, ram)
        u.mem_map(0x0BFA0000, 0x1000); u.mem_write(0x0BFA0700, bytes(range(0x30, 0x3C)))
        for b, n in ((0x40000000, 0x100000), (0x42000000, 0x100000), (0x46000000, 0x100000), (0xE0000000, 0x100000)):
            u.mmio_map(b, n, self._rd, b, self._wr, b)
        u.hook_add(UC_HOOK_MEM_WRITE, self._flash_write, begin=0x08000000, end=0x081FFFFF)
        h = ctypes.c_size_t()
        assert uclib.uc_hook_add(u._uch, ctypes.byref(h), UC_HOOK_BLOCK, ctypes.cast(TICK.cv_block, ctypes.c_void_p), None, ctypes.c_uint64(1), ctypes.c_uint64(0)) == 0
        u.hook_add(UC_HOOK_INTR, self._intr)
        u.hook_add(UC_HOOK_MEM_INVALID, self._bad)
        self.regs, self.tick, self.pend, self.active, self.reset_req, self.dead = {}, False, [], [], False, None
        self.i2c = {I2C1: self._i2c(self.se), I2C2: self._i2c(self.at)}
        self.lcd = {'cs': 1, 'dc': 1, 'cmd': 0, 'buf': bytearray(), 'x': (0, 239), 'y': (0, 239)}
        self.usb = Usb(self); self.texts, self.fb, self.exc_exit, self.nvic = [], None, False, set()
        self.key_seq = []; self.mpu, self.mpu_on, self.fenced = {}, 0, False
        for which in ('boot', 'app'):
            s = self.sym[which]; lo = 0x08000000 if which == 'boot' else 0x08010000
            for n, f in (('cv_gfx_clear', self._h_clear), ('cv_gfx_center', self._h_center), ('cv_gfx_text', self._h_text), ('cv_gfx_wrap', self._h_wrap), ('lcd_show', self._h_show)):
                if n in s: u.hook_add(UC_HOOK_CODE, f, begin=s[n], end=s[n])
        self.stage = 'boot'
        self.se.reset(); self.at.awake = False
        sp, pc = struct.unpack('<II', self.flash[:8]); u.reg_write(UC_ARM_REG_MSP, sp); self.pc = pc

    def _in_app(self): return self.uc.reg_read(UC_ARM_REG_PC) >= 0x08010000

    # ------------------------------------------------------------ cpu
    def step(self):
        """About one millisecond."""
        u = self.uc
        if self.mpu_on and not self.fenced:
            self.fenced = True
            for a, n in ((0x080F0000, 0x110000), (0x20000000, 0xC0000)):
                if not self.may(a, 'x'): u.mem_protect(a, n, UC_PROT_READ | UC_PROT_WRITE)
        if self.tick and 'tick' not in self.pend: self.pend.append('tick')
        self.usb.poll()
        if self.usb.irq() and 73 in self.nvic and 'usb' not in self.pend: self.pend.append('usb')
        self.nrf.ms(self.regs.get(USART2, 0) & 1)
        for _ in range(80):
            if 62 in self.nvic and 62 not in self.pend and 62 not in self.active and self.uart_irq(): self.pend.append(62)
            if self.pend and not self.active and not (u.reg_read(UC_ARM_REG_PRIMASK) & 1): self._enter(self.pend.pop(0))
            self.exc_exit = False
            LEFT.value = 1 << 30 if self.active else BLOCKS_PER_MS
            try: u.emu_start(self.pc | 1, 0xFFFFFFF0)
            except UcError as e:
                if not self.exc_exit and self.dead is None: raise AssertionError(f'CPU fault {e} pc={u.reg_read(UC_ARM_REG_PC):#x} lr={u.reg_read(UC_ARM_REG_LR):#x}')
            if self.dead: raise self.dead
            if self.reset_req:
                self.ram = bytes(u.mem_read(0x20000000, 0xC0000)); self.trace.append('reset'); self.power_on(True); return
            if self.exc_exit: self._leave(); continue
            self.pc = u.reg_read(UC_ARM_REG_PC)
            break
        self.ms_total += 1

    def _enter(self, kind):
        u = self.uc
        sp = u.reg_read(UC_ARM_REG_MSP); psr = u.reg_read(UC_ARM_REG_XPSR) | 0x01000000
        al = sp & 4; sp -= 0x20 + al
        r = [u.reg_read(x) for x in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_LR)]
        u.mem_write(sp, struct.pack('<8I', *r, self.pc & ~1, psr | (0x200 if al else 0)))
        u.reg_write(UC_ARM_REG_MSP, sp); u.reg_write(UC_ARM_REG_LR, 0xFFFFFFF9)
        n = {'tick': 15, 'usb': 16 + 73}.get(kind) or 16 + kind
        u.reg_write(UC_ARM_REG_XPSR, 0x01000000 | n)
        self.pc = struct.unpack('<I', u.mem_read(self.regs.get(0xE000ED08, 0x08000000) + 4 * n, 4))[0]; self.active.append(kind)
    def _leave(self):
        u = self.uc; sp = u.reg_read(UC_ARM_REG_MSP)
        *r, pc, psr = struct.unpack('<8I', u.mem_read(sp, 32)); sp += 0x20 + (4 if psr & 0x200 else 0)
        for x, v in zip((UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12, UC_ARM_REG_LR), r): u.reg_write(x, v)
        u.reg_write(UC_ARM_REG_XPSR, psr & ~0x3FF); u.reg_write(UC_ARM_REG_MSP, sp); self.pc = pc; self.active.pop()
    def _intr(self, u, n, _):
        if n == 8: self.exc_exit = True; u.emu_stop(); return
        self.dead = self.dead or AssertionError(f'CPU exception {n} at {u.reg_read(UC_ARM_REG_PC):#x} lr {u.reg_read(UC_ARM_REG_LR):#x} sp {u.reg_read(UC_ARM_REG_SP):#x}'); u.emu_stop()
    def _bad(self, u, a, addr, size, v, _):
        if self.active and addr >= 0xFFFFFF00: return False
        self.dead = AssertionError(f'bad access {addr:#x} pc {u.reg_read(UC_ARM_REG_PC):#x} lr {u.reg_read(UC_ARM_REG_LR):#x}'); return False

    # ------------------------------------------------------------ screen text
    def _str(self, a): return bytes(self.uc.mem_read(a, 200)).split(b'\0')[0].decode('latin1')
    def _h_clear(self, u, *a): self.next_texts = []
    def _add(self, a): getattr(self, 'next_texts', self.texts).append(self._str(a))
    def _h_center(self, u, *a): self._add(u.reg_read(UC_ARM_REG_R2)); self.quiet = u.reg_read(UC_ARM_REG_LR)
    def _h_text(self, u, *a): self._add(u.reg_read(UC_ARM_REG_R3))
    def _h_wrap(self, u, *a): self._add(struct.unpack('<I', u.mem_read(u.reg_read(UC_ARM_REG_SP), 4))[0])
    def _h_show(self, u, *a):
        p = u.reg_read(UC_ARM_REG_R0)
        self.fb = bytes(u.mem_read(p, 115200)) if p else bytes(115200)
        self.texts = list(getattr(self, 'next_texts', [])) if p else []
        if self.fast: u.reg_write(UC_ARM_REG_PC, u.reg_read(UC_ARM_REG_LR) | 1)
    @property
    def screen(self): return ' | '.join(dict.fromkeys(self.texts))

    # ------------------------------------------------------------ flash
    def _flash_write(self, u, acc, addr, size, val, _):
        cr = self.regs.get(FLASHR + 0x28, 1 << 31)
        off = addr - 0x08000000
        why = None
        if size != 4 or not cr & 1 or self.locked: why = 'flash write while locked'
        elif any(b != 0xFF for b in self.flash[off:off + 4]): why = f'write to unerased flash {addr:#x}'
        elif not self.may(addr, 'w'): why = f'flash write the MPU forbids {addr:#x}'
        elif self.protected(off): why = f'write to protected flash {addr:#x}'
        if why: self.dead = AssertionError(why + f' pc {u.reg_read(UC_ARM_REG_PC):#x}'); u.emu_stop(); return
        if off % 16 == 0:
            self.writes += 1
            if self.cut_at_write is not None and self.writes >= self.cut_at_write:
                self.cut_at_write = None; self.dead = PowerCut(); u.emu_stop(); return
        self.flash[off:off + 4] = struct.pack('<I', val & 0xFFFFFFFF)
    def may(self, addr, what):
        """Does the MPU allow a write ('w') or running code ('x') there? No default map: outside every region, nothing."""
        if not self.mpu_on: return True
        r = [(a, l) for a, l in self.mpu.values() if l & 1 and a & ~31 <= addr <= l | 31]
        assert len(r) <= 1, f'regions overlap at {addr:#x}'
        return bool(r) and (r[0][0] >> 1 & 3 == 0 if what == 'w' else not r[0][0] & 1)
    def protected(self, off):
        a, b = self.wrp & 0x7F, self.wrp >> 16 & 0x7F
        return a <= off // 0x2000 <= b
    locked = True; optlocked = True

    # ------------------------------------------------------------ peripherals
    def _i2c(self, chip): return {'chip': chip, 'isr': 1, 'tx': bytearray(), 'n': 0, 'rx': b'', 'addr': 0, 'rd': False}
    def _rd(self, u, off, size, base):
        a = base + off; r = self.regs.get(a & ~3, 0)
        pg = a & ~0x3FF
        if pg == RCC:
            o = a - RCC
            if o == 0: v = r & ~0x02002400; r = v | (0x400 if v & 0x100 else 0) | (0x2000 if v & 0x1000 else 0) | (0x02000000 if v & 0x01000000 else 0)
            elif o == 0x1C: r = (r & ~0xC) | (r & 3) << 2
            elif o == 0xF4: r = 1 << 27 if self.brownout else 0
        elif pg == TAMP: r = self.tamp.get(a - TAMP, 0) if self._tamp_on() and not (a - TAMP >= 0x100 and self.tamp.get(0x30)) else 0
        elif pg == PWR and a - PWR == 0x0C: r = (r & ~0xC000) | (0x8000 if r & 0x30000 else 0) | (0x4000 if r & 0x40000 else 0)
        elif pg == FLASHR:
            o = a - FLASHR
            if o in (0x20, 0x30): r = 0
            elif o == 0x28: r = (r & ~(3 << 30)) | (1 << 31 if self.locked else 0) | (1 << 30 if self.optlocked else 0)
            elif o == 0x40: r = self.regs.get(a, self.optr)
            elif o == 0x58: r = self.regs.get(a, self.wrp)
            elif o == 0x44: r = self.regs.get(a, self.start_at)
        elif a == RNG + 4: r = 1
        elif a == RNG + 8: r = random.getrandbits(32) | 1
        elif a == RNG: r &= ~(1 << 30)
        elif pg in GPIO and a & 0x3FF == 0x10: r = self.gpio_in(GPIO[pg])
        elif pg in (I2C1, I2C2):
            i = self.i2c[pg]; o = a & 0x3FF
            if o == 0x18: r = i['isr']
            elif o == 0x24:
                r = i['rx'][0]; i['rx'] = i['rx'][1:]
                if not i['rx']: i['isr'] = (i['isr'] & ~4) | 0x20
        elif a == SPI1 + 0x14: r = 0x1002
        elif a == USART2 + 0x1C: r = 0xC0 | (0x20 if self.nrf.rx else 0)
        elif a == USART2 + 0x24: r = self.nrf.rx.pop(0) if self.nrf.rx else 0
        elif OTG <= a < OTG + 0x20000: return self.usb.read(a - OTG)
        elif a == 0xE0001004: self.cyc = r = (getattr(self, 'cyc', 0) + 40000) & 0xFFFFFFFF
        elif a == 0xE000E010: r |= 0
        return r >> (8 * (a & 3)) & (1 << 8 * size) - 1
    def _wr(self, u, off, size, v, base):
        a = base + off; pg = a & ~0x3FF; v &= 0xFFFFFFFF
        if a == SPI1 + 0x20: self._spi(v & 0xFF); return
        if a == USART2 + 0x28: self.nrf.from_main(v & 0xFF); return
        if OTG <= a < OTG + 0x20000: self.usb.write(a - OTG, v); return
        if pg == TAMP:
            o = a - TAMP
            if not self._tamp_on() or not self.regs.get(PWR + 0x28, 0) & 1: return
            if o == 0x3C: self.tamp[0x30] = self.tamp.get(0x30, 0) & ~v
            elif o < 0x100 or not self.tamp.get(0x30): self.tamp[o] = v     # keys stay blocked while an alarm is on
            return
        if a == RCC + 0xF4: self.brownout = self.brownout and not v & 1 << 23; return
        if pg in GPIO and a & 0x3FF == 0x18: self._bsrr(GPIO[pg], v); return
        self.regs[a & ~3] = v
        if pg == FLASHR: self._flash_reg(a - FLASHR, v)
        elif pg in (I2C1, I2C2): self._i2c_wr(self.i2c[pg], a & 0x3FF, v)
        elif a == 0xE000ED0C and v == 0x05FA0004: self.reset_req = True; u.emu_stop()
        elif a == 0xE000ED0C and v >> 16 == 0x05FA and v & 4: self.reset_req = True; u.emu_stop()
        elif a == 0xE000E010: self.tick = v & 3 == 3; self.pend = [p for p in self.pend if self.tick or p != 'tick']
        elif 0xE000E100 <= a < 0xE000E140: self.nvic |= {(a - 0xE000E100) * 8 + i for i in range(32) if v >> i & 1}
        elif 0xE000E180 <= a < 0xE000E1C0: self.nvic -= {(a - 0xE000E180) * 8 + i for i in range(32) if v >> i & 1}
        elif a == 0xE000ED10 and v & 4: self.stops += 1
        elif a == 0xE000ED9C: self.mpu[self.regs.get(0xE000ED98, 0)] = [v, 0]
        elif a == 0xE000EDA0: self.mpu[self.regs.get(0xE000ED98, 0)][1] = v
        elif a == 0xE000ED94: self.mpu_on = v & 1
    def _tamp_on(self): return self.regs.get(RCC + 0x94, 0) & 4 and self.regs.get(RCC + 0xA8, 0) & 1 << 21
    def alarm(self, n, brownout=False):
        """Internal tamper n goes off, as the chip would do it: flag, keys and SRAM2 erased, interrupt."""
        bit = 1 << (15 + n)
        if not self.tamp.get(0, 0) & bit or n <= 2 and not self.regs.get(PWR + 0x20, 0) & 16: return False
        self.tamp = {k: v for k, v in self.tamp.items() if k < 0x100}; self.tamp[0x30] = bit; self.brownout = brownout
        self.uc.mem_write(0x20030000, bytes(0x10000))
        if self.tamp.get(0x2C, 0) & bit and 4 in self.nvic: self.pend.insert(0, 4)
        return True
    def uart_irq(self): c = self.regs.get(USART2, 0); return c & 1 and (c & 0x20 and self.nrf.rx or c & 0x80)
    def _flash_reg(self, o, v):
        if o == 8: self.keyseq = (getattr(self, 'keyseq', []) + [v])[-2:]; self.locked = self.locked and self.keyseq != [0x45670123, 0xCDEF89AB]
        if o == 0x10: self.okey = (getattr(self, 'okey', []) + [v])[-2:]; self.optlocked = self.optlocked and self.okey != [0x08192A3B, 0x4C5D6E7F]
        if o == 0x28:
            if v >> 31: self.locked = self.optlocked = True
            elif v & 1 << 16:
                assert not self.locked and v & 2, 'erase while locked'
                p = (v >> 3 & 127) + (128 if v & 1 << 11 else 0)
                assert not self.protected(p * 0x2000), 'erase of protected page'
                self.flash[p * 0x2000:(p + 1) * 0x2000] = b'\xff' * 0x2000
                self.uc.mem_write(0x08000000 + p * 0x2000, b'\xff' * 0x2000)
            elif v & 1 << 17 and not self.optlocked:
                self.optr = self.regs.get(FLASHR + 0x40, self.optr); self.wrp = self.regs.get(FLASHR + 0x58, self.wrp); self.start_at = self.regs.get(FLASHR + 0x44, self.start_at); self.regs[FLASHR + 0x28] = v & ~(1 << 17)
            elif v & 1 << 27: self.reset_req = True; self.uc.emu_stop()
    def _i2c_wr(self, i, o, v):
        c = i['chip']
        if o == 4 and v & 0x2000:
            i['addr'], i['n'], i['rd'] = v >> 1 & 0x7F, v >> 16 & 0xFF, bool(v & 0x400); i['isr'] = 1
            if i['rd']:
                d = c.read(i['n']) if i['addr'] == (0x48 if isinstance(c, SE050) else 0x60) else None
                if d is None: i['isr'] = 0x31
                else: i['rx'], i['isr'] = d, 5
            elif i['n'] == 0:
                if i['addr'] == 0 and isinstance(c, ATECC) and not c.dead: c.wake()
                i['isr'] = 0x31
            else: i['tx'], i['isr'] = bytearray(), 3
        elif o == 0x28:
            i['tx'].append(v & 0xFF)
            if len(i['tx']) == i['n']: i['isr'] = 0x21 if c.write(bytes(i['tx'])) else 0x31
        elif o == 0x1C: i['isr'] &= ~(v & 0x3F38) | 1
        elif o == 0: i['isr'] = 1 if not v & 1 else i['isr']
    def gpio_in(self, p):
        if p == 'H': return (8 if 1 in self.keys else 0) | self.nrf.dio()
        if p == 'B': return (0 if 2 in self.keys else 0x10) | (0 if 3 in self.keys else 0x20)
        return 0x200 if p == 'A' and self.vbus else 0
    pins = {}
    def _bsrr(self, p, v):
        if p == 'H':
            if v & 1: self.pins['H', 0] = 1
            elif v >> 16 & 1: self.pins['H', 0] = 0
            if v & 2 and self.pins.get(('H', 1)) == 0: self.nrf.rise(self.pins.get(('H', 0), 1) if self.regs.get(GPIOH, 0) & 3 == 1 else None)
            if v & 2: self.pins['H', 1] = 1
            elif v >> 17 & 1: self.pins['H', 1] = 0
            return
        for n in range(16):
            if v >> n & 1: self.pins[p, n] = 1
            elif v >> (n + 16) & 1: self.pins[p, n] = 0
        if p == 'B' and v & 1 << 31: self.se.reset()
        if p == 'A':
            if v & 1 << 4: self._lcd_end()
            if v & (2 | 2 << 16): self.nrf.set_power(self.pins['A', 1])
    # ST7789: enough to rebuild the picture from the bytes on the wire
    def _spi(self, b):
        l = self.lcd
        assert self.pins.get(('A', 4)) == 0, 'SPI without chip select'
        if self.pins.get(('A', 6)) == 0: l['cmd'], l['buf'] = b, bytearray()
        else: l['buf'].append(b)
    def _lcd_end(self):
        l = self.lcd
        if l['cmd'] == 0x2C and l['buf']: self.panel = bytes(l['buf'])
        l['cmd'], l['buf'] = 0, bytearray()

    # ------------------------------------------------------------ person and computer
    def lcd_on(self): return self.pins.get(('B', 0)) == 1
    def usb_joined(self): return not self.usb.r.get(0x804, 2) & 2
    def run(self, ms):
        for _ in range(ms): self.step()
    def until(self, f, ms=60000, what=''):
        for _ in range(ms):
            if f(): return
            self.step()
        raise AssertionError(f'timed out: {what}; screen: {self.screen}')
    def want(self, t, ms=60000): self.until(lambda: t in self.screen, ms, 'want ' + t)
    def press(self, k, hold=70): self.run(60); self.keys = {k}; self.run(hold); self.keys = set(); self.run(70)
    def send(self, cmd, data=b''):
        m = struct.pack('>HH', cmd, len(data)) + data; m += struct.pack('>I', zlib.crc32(m))
        n, off = 0, 0
        while off < len(m):
            h = b'\xc0\x1d\0' + bytes([n]) + (struct.pack('>H', len(m)) if n == 0 else b'')
            c = m[off:off + 64 - len(h)]; off += len(c); n += 1
            self.usb.out.append((h + c).ljust(64, b'\0'))
    def recv(self, ms=60000):
        self.until(lambda: self._msg() is not None, ms, 'reply'); r = self._m; self._m = None; return r
    _m = None
    def _msg(self):
        if self._m: return self._m
        q = self.usb.inn
        if not q: return None
        total = q[0][4] << 8 | q[0][5]; n = 1 if total <= 58 else 1 + -(-(total - 58) // 60)
        if len(q) < n: return None
        b = q[0][6:] + b''.join(p[4:] for p in q[1:n]); del q[:n]; b = b[:total]
        assert zlib.crc32(b[:-4]) == struct.unpack('>I', b[-4:])[0]
        self._m = (b[0] << 8 | b[1], b[4:-4]); return self._m
    def ask(self, cmd, data=b'', ms=60000): self.send(cmd, data); return self.recv(ms)

class Usb:
    """The full-speed core as TinyUSB drives it (FIFO mode) and a small host."""
    def __init__(self, b): self.b, self.r, self.out, self.inn = b, {}, [], []; self.clear()
    def clear(self):
        self.rx, self.fifo, self.pop, self.phase, self.ctl_in, self.sts, self.epint = [], {i: b'' for i in range(6)}, b'', 0, b'', 0, {}
        self.steps = []; self.cur = None; self.mounted = False; self.wait = 30
    def irq(self): return bool(self.gint() & self.r.get(0x18, 0)) and self.r.get(8, 0) & 1
    def gint(self):
        v = self.sts | (0x10 if self.rx else 0)
        for e in range(6):
            if self.epint.get(('i', e), 0) & self.r.get(0x810, 0) or (self.r.get(0x834, 0) >> e & 1): v |= 1 << 18
            if self.epint.get(('o', e), 0) & self.r.get(0x814, 0): v |= 1 << 19
        return v
    def read(self, o):
        if o >= 0x1000: d, self.pop = self.pop[:4], self.pop[4:]; return int.from_bytes(d.ljust(4, b'\0'), 'little')
        if o == 0x14: return self.gint()
        if o == 0x10: return 0x80000000
        if o == 0x40: return 0x4F54330A
        if o == 0x3C: return 0x3000
        if o == 0x44: return 0
        if o == 0x48: return 0x229ED520 & ~(3 << 6) | 1 << 8
        if o == 0x4C: return 0x0200D1E8
        if o == 0x50: return 0x17F08030
        if o == 0x20:
            if not self.rx: return 0
            s, d = self.rx.pop(0); self.pop = d
            ps, ep = s >> 17 & 15, s & 15
            if ps == 4: self.epint['o', ep] = self.epint.get(('o', ep), 0) | 8
            if ps == 3: self.epint['o', ep] = self.epint.get(('o', ep), 0) | 1; self.r[0xB00 + 0x20 * ep] &= ~(1 << 31)
            return s
        if o == 0x818:
            v = 0
            for e in range(6):
                if self.epint.get(('i', e), 0) & self.r.get(0x810, 0) or self.r.get(0x834, 0) >> e & 1: v |= 1 << e
                if self.epint.get(('o', e), 0) & self.r.get(0x814, 0): v |= 1 << (16 + e)
            return v
        if o == 0x808: return 3 << 1
        if 0x900 <= o < 0xB00:
            e, x = (o - 0x900) >> 5, o & 0x1F
            if x == 8: return self.epint.get(('i', e), 0) | 0x80
            if x == 0x18: return 0x80
        if 0xB00 <= o < 0xD00 and o & 0x1F == 8: return self.epint.get(('o', (o - 0xB00) >> 5), 0)
        return self.r.get(o, 0)
    def write(self, o, v):
        if o >= 0x1000: self.fifo[(o >> 12) - 1] += struct.pack('<I', v); return
        if o == 0x14: self.sts &= ~v; return
        if o == 0x10: return
        if 0x900 <= o < 0xB00 and o & 0x1F == 8: self.epint['i', (o - 0x900) >> 5] = self.epint.get(('i', (o - 0x900) >> 5), 0) & ~v; return
        if 0xB00 <= o < 0xD00 and o & 0x1F == 8: self.epint['o', (o - 0xB00) >> 5] = self.epint.get(('o', (o - 0xB00) >> 5), 0) & ~v; return
        if 0x900 <= o < 0xD00 and o & 0x1F == 0:
            old = self.r.get(o, 0)
            if v & 1 << 30: v &= ~(1 << 31)                       # disable
            elif old & 1 << 31: v |= 1 << 31
            v &= ~(3 << 26 | 1 << 30)
        if o == 0x804 and v & 2 and self.mounted: r = self.r; self.clear(); self.r = r; self.out, self.inn = [], []
        self.r[o] = v
    # one bus event per call
    SETUP = [('reset',), ('in', '8006000100004000'), ('out0', '0005070000000000'), ('in', '8006000100001200'), ('in', '8006000200000900'),
             ('in', '800600020000ff00'), ('out0', '0009010000000000'), ('out0', '210a000000000000'), ('in', '810600220000ff00')]
    def poll(self):
        if not self.b.vbus or self.r.get(0x804, 2) & 2 or not self.r.get(8, 0) & 1: return
        if self.wait: self.wait -= 1; return
        if self.gint() & self.r.get(0x18, 0) & ~0x8: return
        if not self.mounted: self.enumerate(); return
        i = 1; c = self.r.get(0x900 + 0x20, 0)
        if c >> 31 & 1:
            n = self.r.get(0x930, 0) & 0x7FFFF
            if len(self.fifo[1]) >= n: self.inn.append(self.fifo[1][:n]); self.fifo[1] = b''; self.done_in(1); return
        if self.out and self.r.get(0xB20, 0) >> 31 & 1:
            d = self.out.pop(0); self.rx += [(2 << 17 | len(d) << 4 | 1, d), (3 << 17 | 1, b'')]
    def done_in(self, e): self.epint['i', e] = self.epint.get(('i', e), 0) | 1; self.r[0x900 + 0x20 * e] &= ~(1 << 31)
    def enumerate(self):
        if self.cur is None:
            if self.phase == len(self.SETUP): self.mounted = True; return
            self.cur = [*self.SETUP[self.phase]]; self.phase += 1; k = self.cur
            if k[0] == 'reset': self.sts |= 1 << 12 | 1 << 13; self.cur = None; self.wait = 5; return
            s = bytes.fromhex(k[1]); self.rx += [(6 << 17 | 8 << 4, s), (4 << 17, b'')]; self.got = b''; self.want = s[6] | s[7] << 8; self.st = 'data' if k[0] == 'in' else 'status'; self.t = 0; return
        self.t += 1
        assert self.t < 300, f'USB control request {self.cur} not answered'
        c = self.r.get(0x900, 0)
        if self.st == 'status_out':
            if self.r.get(0xB00, 0) >> 31 & 1:
                self.rx += [(2 << 17, b''), (3 << 17, b'')]; self.descriptor(); self.cur = None
            return
        if c >> 21 & 1 and self.r.get(0x900, 0) >> 21 & 1: raise AssertionError(f'USB stall on {self.cur}')
        if c >> 31 & 1:
            n = self.r.get(0x910, 0) & 0x7F
            if len(self.fifo[0]) < n: return
            d = self.fifo[0][:n]; self.fifo[0] = b''; self.got += d; self.done_in(0)
            if self.st == 'status': self.cur = None
            elif n < 64 or len(self.got) >= self.want: self.st = 'status_out'
    def descriptor(self):
        self.desc = getattr(self, 'desc', {}); self.desc[self.cur[1]] = self.got
