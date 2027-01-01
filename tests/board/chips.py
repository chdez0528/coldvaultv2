"""Models of the SE050C1 and ATECC608B, as far as the firmware uses them.
Written from the public documents (UM11225, AN12413, GP SCP03; Microchip's
cryptoauthlib), not from the firmware. A model cannot prove the real chip agrees."""
import hashlib, os, struct
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.cmac import CMAC
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils

def ecb(k, d):
    c = Cipher(algorithms.AES(k), modes.ECB()).encryptor(); return c.update(d) + c.finalize()
def ecb_dec(k, d):
    c = Cipher(algorithms.AES(k), modes.ECB()).decryptor(); return c.update(d) + c.finalize()
def cbc(k, iv, d, enc):
    c = Cipher(algorithms.AES(k), modes.CBC(iv)); c = c.encryptor() if enc else c.decryptor(); return c.update(d) + c.finalize()
def cmac(k, d):
    c = CMAC(algorithms.AES(k)); c.update(d); return c.finalize()
def pad(d): d += b'\x80'; return d + bytes(-len(d) % 16)
def unpad(d): return d.rstrip(b'\0')[:-1]
def tlvs(d):
    out, i = [], 0
    while i < len(d):
        t, n, i = d[i], d[i + 1], i + 2
        if n == 0x81: n, i = d[i], i + 1
        elif n == 0x82: n, i = d[i] << 8 | d[i + 1], i + 2
        out.append((t, d[i:i + n])); i += n
    return out

class SE050:
    FACTORY = [bytes.fromhex(x) for x in ('852B5962E9CCE5D0BE746B833BCC6287', 'DB0AA319A408696C8E107AB4E3C26B47', '4C2F75C6A278A4AEE5C9AF7C50EEA80C')]
    READ, DELETE, SIGN = 0x00200000, 0x00040000, 0x10000000
    def __init__(self):
        self.keys, self.obj, self.log, self.dead, self.cut_after_putkey, self.required = list(self.FACTORY), {}, [], False, None, False
        self.reset()
    def reset(self):
        self.out, self.chain, self.tx_seq, self.sel, self.scp, self.sess = b'', b'', 0, None, None, {}
    @staticmethod
    def crc(d):
        c = 0xFFFF
        for b in d:
            c ^= b
            for _ in range(8): c = (c >> 1) ^ 0x8408 if c & 1 else c >> 1
        c ^= 0xFFFF
        return bytes([c & 0xFF, c >> 8])
    def frame(self, pcb, inf=b''):
        f = bytes([0xA5, pcb, len(inf)]) + inf; self.out += f + self.crc(f)
    def write(self, d):
        if self.dead: return False
        assert d[0] == 0x5A and d[2] == len(d) - 5 and self.crc(d[:-2]) == d[-2:], 'T=1 frame ' + d.hex()
        self.out = b''
        pcb, inf = d[1], d[3:-2]
        if pcb & 0xC0 == 0xC0:
            t = pcb & 0x1F
            if t == 0x0F: self.reset()
            self.frame(0xE0 | t, bytes.fromhex('00A0000003960403E800FE020B03E80801000000006400000A4A434F503420415450 4F'.replace(' ', '')) if t in (0x0F, 7) else b'')
        elif pcb & 0x80 == 0:
            self.chain += inf
            if pcb & 0x20: self.frame(0x80 | ((pcb >> 2 ^ 0x10) & 0x10)); return True
            a, self.chain = self.chain, b''
            r = self.apdu(a)
            assert len(r) <= 254
            self.frame(self.tx_seq << 6, r); self.tx_seq ^= 1
        else: raise AssertionError('R-frame from host')
        return True
    def read(self, n):
        if self.dead or not self.out: return None
        r, self.out = self.out[:n], self.out[n:]
        return r.ljust(n, b'\xff')
    def apdu(self, a):
        cla, ins, p1, p2 = a[:4]
        body = a[5:5 + a[4]] if len(a) > 5 and a[4] else (a[7:7 + (a[5] << 8 | a[6])] if len(a) > 7 else b'')
        if ins == 0xA4:
            self.sel = 'applet' if body[:3] == b'\xa0\0\0' else 'ssd'; self.scp = None
            return (bytes([3, 1, 0, 0x3F, 0xFF, 1, 0x0B]) if self.sel == 'applet' else b'\x6f\0') + b'\x90\0'
        if ins == 0x50:
            assert p1 == 0x0B and len(body) == 8
            self.hc, self.cc = body, os.urandom(8)
            kd = lambda k, c, L: cmac(k, bytes(11) + bytes([c, 0]) + struct.pack('>H', L) + b'\x01' + self.hc + self.cc)
            self.S = (kd(self.keys[0], 4, 128), kd(self.keys[1], 6, 128), kd(self.keys[1], 7, 128)); self.kd = kd
            return bytes(10) + bytes([0x0B, 3, 0]) + self.cc + self.crypt(0) + b'\x90\0'
        if ins == 0x82:
            m = cmac(self.S[1], bytes(16) + a[:5] + body[:-8])
            if body[-8:] != m[:8] or body[:8] != self.crypt(1) or p1 != 0x33: self.scp = None; return b'\x63\0'
            self.scp = {'mcv': m, 'ctr': 1}; return b'\x90\0'
        if not self.scp:                                        # outside the channel, as AN12413 SetPlatformSCPRequest says
            if self.sel != 'applet' or self.required: return b'\x69\x85'
            self.plain = getattr(self, 'plain', 0) + 1; return self.cmd(ins, p1, p2, body, None)
        assert cla & 4, 'plain command inside the channel'
        s = self.scp
        m = cmac(self.S[1], s['mcv'] + a[:5] + body[:-8])
        if m[:8] != body[-8:]: self.scp = None; return b'\x69\x88'
        s['mcv'] = m
        ctr = s['ctr'].to_bytes(16, 'big'); enc = body[:-8]
        data = unpad(cbc(self.S[0], ecb(self.S[0], ctr), enc, False)) if enc else b''
        if enc: s['ctr'] += 1
        r = self.gp(p1, p2, data) if ins == 0xD8 else self.cmd(ins, p1, p2, data, None)
        if r[-2:] != b'\x90\0': return r[-2:]
        d = cbc(self.S[0], ecb(self.S[0], b'\x80' + ctr[1:]), pad(r[:-2]), True) if len(r) > 2 else b''
        return d + cmac(self.S[2], s['mcv'] + d + b'\x90\0')[:8] + b'\x90\0'
    def crypt(self, c): return cmac(self.S[1], bytes(11) + bytes([c, 0, 0, 0x40, 1]) + self.hc + self.cc)[:8]
    def gp(self, p1, p2, d):
        if self.sel != 'ssd' or (p1, p2, d[0]) != (0x0B, 0x81, 0x0B): return b'\x6a\x80'
        new, kc = [], b'\x0b'
        for i in range(3):
            q = d[1 + 23 * i:24 + 23 * i]
            assert q[:3] == b'\x88\x11\x10' and q[19] == 3
            k = ecb_dec(self.keys[2], q[3:19])
            if ecb(k, b'\x01' * 16)[:3] != q[20:23]: return b'\x6a\x80'
            new.append(k); kc += q[20:23]
        self.keys = new; self.log.append('rotated')
        if self.cut_after_putkey: self.cut_after_putkey()
        return kc + b'\x90\0'
    def allowed(self, o, right, who):
        return any(r & right and a in (0, who) for a, r in o['policy'])
    def cmd(self, ins, p1, p2, d, who):
        t = tlvs(d); T = dict(t); oid = T.get(0x41, b'').hex()
        ok, no = b'\x90\0', b'\x69\x86'
        if self.sel != 'applet': return b'\x6d\0'
        if (ins, p2) == (4, 0x52):
            if who != '7fff0207' or T[0x41] not in (b'\1', b'\2'): return no
            self.required = T[0x41] == b'\1' and not getattr(self, 'liar', False)
            hook = getattr(self, 'cut_after_required', None)
            if hook: hook()
            return ok
        if (ins, p2) == (4, 0x49):
            n = int.from_bytes(T[0x41], 'big'); return b'\x41\x82' + struct.pack('>H', n) + os.urandom(n) + ok
        if (ins & 0x1F) == 1:
            if oid in self.obj: return no
            pol = [(p[1:5].hex(), int.from_bytes(p[5:9], 'big')) for p in (T[0x11][i:i + 9] for i in range(0, len(T[0x11]), 9))]
            pol = [(0 if a == '00000000' else a, r) for a, r in pol]
            if p1 == 0x61:
                assert T[0x42] == b'\x03' and 0x43 not in T and 0x44 not in T
                k = ec.generate_private_key(ec.SECP256R1())
                self.obj[oid] = {'kind': 'ec', 'k': k, 'v': k.public_key().public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint), 'policy': pol}
                if getattr(self, 'cut_after_identity', None): self.cut_after_identity()
            elif p1 == 7:
                assert ins == 0x41 and 4 <= len(T[0x42]) <= 16
                self.obj[oid] = {'kind': 'pin', 'v': T[0x42], 'max': int.from_bytes(T.get(0x12, b''), 'big') or 1 << 15, 'bad': 0, 'policy': pol}
            else:
                assert p1 == 6 and len(T[0x44]) == int.from_bytes(T[0x43], 'big') and len(T[0x44]) % 16 == 0
                hook = getattr(self, 'on_file', None)
                if hook: hook(oid, False)
                self.obj[oid] = {'kind': 'file', 'v': T[0x44], 'policy': pol}
                if hook: hook(oid, True)
            return ok
        if (ins, p2) == (4, 0x1B):
            o = self.obj.get(oid)
            if not o or o['kind'] != 'pin' or o['bad'] >= o['max']: return b'\x69\x85'
            if len(self.sess) >= 2: return b'\x69\x85'            # AN12413: MAX_NUMBER_OF_SESSIONS is 2
            sid = os.urandom(8); self.sess[sid] = [oid, False]; return b'\x41\x08' + sid + ok
        if ins == 5:
            sid, a = T[0x10], T[0x41]
            if sid not in self.sess: return b'\x69\x85'
            s = self.sess[sid]; inner = a[5:5 + a[4]] if len(a) > 4 else b''
            if (a[1], a[3]) == (4, 0x2C):
                o = self.obj[s[0]]; v = dict(tlvs(inner))[0x41]
                if o['bad'] >= o['max']: return b'\x69\x85'
                if v != o['v']: o['bad'] += 1; return b'\x69\x85'   # AN12413 3.6.5: stays, and cannot be closed, until a reset
                o['bad'] = 0; s[1] = True; return ok
            if (a[1], a[3]) == (4, 0x1C): del self.sess[sid]; return ok
            return self.cmd(a[1], a[2], a[3], inner, s[0]) if s[1] else b'\x69\x85'
        if (ins, p2) == (2, 0):
            o = self.obj.get(oid)
            if not o or not self.allowed(o, self.READ, who): return no
            assert 0x43 not in T or int.from_bytes(T[0x43], 'big') == len(o['v'])
            return b'\x41\x82' + struct.pack('>H', len(o['v'])) + o['v'] + ok
        if (ins, p1, p2) == (3, 0x0C, 9):
            o = self.obj.get(oid)
            if not o or o['kind'] != 'ec' or not self.allowed(o, self.SIGN, who): return no
            assert T[0x42] == b'\x21' and len(T[0x43]) == 32
            s = o['k'].sign(T[0x43], ec.ECDSA(utils.Prehashed(hashes.SHA256()))); return b'\x41' + bytes([len(s)]) + s + ok
        if (ins, p2) == (4, 0x28):
            o = self.obj.get(oid)
            if not o or not self.allowed(o, self.DELETE, who): return no
            hook = getattr(self, 'on_delete', None)
            if hook: hook(oid, False)
            del self.obj[oid]
            if hook: hook(oid, True)
            return ok
        if (ins, p2) == (4, 0x27): return b'\x41\x01' + (b'\x01' if oid in self.obj else b'\x02') + ok
        return b'\x6d\0'

class ATECC:
    def __init__(self):
        self.cfg = bytearray(128); self.cfg[:16] = bytes.fromhex('0123aabb00006002') + bytes.fromhex('ccddeeffee000100')
        self.cfg[16:20] = bytes.fromhex('c0000000'); self.cfg[20:52] = bytes.fromhex('83208720') * 8
        self.cfg[86] = self.cfg[87] = 0x55; self.cfg[96:128] = bytes.fromhex('33003300') * 8
        self.slot0, self.count, self.out, self.awake, self.dead = b'\xff' * 32, 0, b'', False, False
    @staticmethod
    def crc(d):
        c = 0
        for b in d:
            for i in range(8):
                t = (b >> i & 1) ^ (c >> 15); c = (c << 1) & 0xFFFF
                if t: c ^= 0x8005
        return struct.pack('<H', c)
    def wake(self): self.awake, self.out = True, b'\x04\x11\x33\x43'
    def reply(self, d): f = bytes([len(d) + 3]) + d; self.out = f + self.crc(f)
    def write(self, d):
        if self.dead or not self.awake: return False
        if d == b'\x02': self.awake = False; return True
        assert d[0] == 3 and d[1] == len(d) - 1 and self.crc(d[1:-2]) == d[-2:], 'ATECC frame ' + d.hex()
        self.reply(self.run(d[2], d[3], d[4] | d[5] << 8, d[6:-2])); return True
    def read(self, n):
        if self.dead or not self.awake or not self.out: return None
        r, self.out = self.out[:n], b''; return r.ljust(n, b'\xff')
    def run(self, op, p1, p2, d):
        cl, dl = self.cfg[87] == 0, self.cfg[86] == 0
        if op == 0x02 and p1 == 0: return bytes(self.cfg[p2 * 4:p2 * 4 + 4])
        if op == 0x12 and p1 == 0:
            if cl or not (4 <= p2 < 21 or 22 <= p2 < 32): return b'\x03'
            self.cfg[p2 * 4:p2 * 4 + 4] = d; return b'\0'
        if op == 0x12 and p1 == 0x82 and p2 == 0:
            if not cl or dl: return b'\x0f'
            self.slot0 = bytes(d); return b'\0'
        if op == 0x17:
            i = 87 if p1 == 0x80 else 86
            if self.cfg[i] == 0 or (p1 == 0x81 and not cl): return b'\x0f'
            self.cfg[i] = 0; return b'\0'
        if op == 0x1B: return os.urandom(32) if cl else b'\xff\xff\0\0' * 8
        if op == 0x24:
            if not dl: return b'\x0f'
            self.count += p1 & 1; return struct.pack('<I', self.count)
        if op == 0x08:
            if not dl: return b'\x0f'
            sn = bytes(self.cfg[0:4]) + bytes(self.cfg[8:13])
            return hashlib.sha256(self.slot0 + d + bytes([8, p1]) + struct.pack('<H', p2) + bytes(11) + sn[8:9] + bytes(4) + sn[:2] + bytes(2)).digest()
        return b'\x03'
