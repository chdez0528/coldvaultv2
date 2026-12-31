#!/usr/bin/env python3
"""Adds tokens on OP Mainnet, Linea, Gnosis, Sonic, Cronos, HyperEVM, Tron and Solana.

  make-more-tokens.py <file with one list per line: <source> <chain> <symbol> <address> <decimals> <name>, tab-separated>

Same rule as make-tokens.py: two lists kept by different people must give the same
address, decimals and symbol. The one exception is marked ISSUER: the company that
issues the token published that entry itself. Run it after make-tokens.py.
"""
import collections, json, os, re, sys
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVM = {'10': 7, '59144': 8, '100': 9, '146': 10, '25': 11, '999': 12}   # position in g_nets, cv_coin_registry.c
PINNED = {('10', 'USDC'): '0x0b2c639c533813f4aa9d7837caf62653d097ff85', ('10', 'USDT'): '0x94b008aa00579c1307b0ef2c499ad98a8ce58e58',
          ('59144', 'USDC'): '0x176211869ca2b568f2a7d4ee941e073a821ee1ff', ('100', 'USDC'): '0xddafbb505ad214d7b80b1f830fccc89b60fb7a83',
          ('25', 'USDC'): '0xc21223249ca28397b4b6541dffaecc539bff0c59', ('25', 'USDT'): '0x66e428c3f67a68878562e79a0234c1f83c208770',
          ('999', 'USDC'): '0xb88339cb7199b77e23db6e890353e22632ba630f', ('tron', 'USDT'): 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t',
          ('solana', 'USDC'): 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', ('solana', 'USDT'): 'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB'}
A58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
def b58(s, n):
    v = 0
    for c in s: v = v * 58 + A58.index(c)
    return v.to_bytes(n, 'big')
def norm(s): return s.replace('₮', 'T').strip().lstrip('$').upper()
seen = collections.defaultdict(dict)
for l in open(sys.argv[1], encoding='utf-8'):
    src, c, s, a, d, n = l.rstrip('\n').split('\t')
    seen[c, a.lower() if c in EVM else a][src] = (s, int(d), n)
per = collections.defaultdict(lambda: collections.defaultdict(list))
for (c, a), v in seen.items():
    if len(v) < 2 and 'ISSUER' not in v: continue
    if len({d for _, d, _ in v.values()}) != 1: continue
    top, k = collections.Counter(norm(s) for s, _, _ in v.values()).most_common(1)[0]
    if k < 2 and 'ISSUER' not in v: continue
    s, d, n = next(x for x in v.values() if norm(x[0]) == top)
    s = s.replace('₮', 'T').strip()
    if re.fullmatch(r'[A-Za-z0-9$][A-Za-z0-9.+$_-]{0,10}', s) and 0 <= d <= 24: per[c][top].append((len(v), a, s, d, n.encode('ascii', 'ignore').decode()[:40]))
out = []
for c, m in per.items():
    for top, l in m.items():
        if (c, top) == ('solana', 'SOL'): continue    # the wrapped coin would look like the real one
        pin = next((x for x in l if PINNED.get((c, x[2])) == x[1]), None)
        l.sort(reverse=True)
        if pin is None and len(l) > 1 and l[0][0] < l[1][0] + 2: continue    # two contracts, one symbol: neither
        out.append((c, *(pin or l[0])[1:]))
have = {(c, s): a for c, a, s, d, n in out}
for k, a in PINNED.items(): assert have.get(k) == a, (k, have.get(k))
P = os.path.join(ROOT, 'core/coins/cv_tokens.c'); J = os.path.join(ROOT, 'app/internal/chain/tokens.json')
old = [l for l in open(P) if not re.match(r'    \{ (\d+),', l) or int(re.match(r'    \{ (\d+),', l)[1]) < 7]
end = next(i for i, l in enumerate(old) if l == '};\n')
evm = sorted((t for t in out if t[0] in EVM), key=lambda t: (EVM[t[0]], t[1]))
old[end:end] = ['    { %d, %d, { %s }, "%s" },\n' % (EVM[c], d, ','.join('0x' + a[i:i + 2] for i in range(2, 42, 2)), s) for c, a, s, d, n in evm]
open(P, 'w').writelines(old)
j = [t for t in json.load(open(J)) if str(t['c']) not in EVM] + [{'c': int(c), 'a': a, 's': s, 'd': d, 'n': n} for c, a, s, d, n in evm]
json.dump(j, open(J, 'w'), separators=(',', ':'), ensure_ascii=True)
two = sorted(t for t in out if t[0] not in EVM); two.sort(key=lambda t: t[0] != 'tron')
with open(os.path.join(ROOT, 'core/coins/cv_tokens2.c'), 'w') as f:
    f.write('/* Made by scripts/make-more-tokens.py. Do not edit. */\n#include "cv_coins_more.h"\nconst cv_token2_t cv_tokens2[] = {\n')
    for c, a, s, d, n in two:
        raw = b58(a, 25)[1:21] if c == 'tron' else b58(a, 32)
        f.write('    { %d, %d, { %s }, "%s" },\n' % (c != 'tron', d, ','.join('0x%02x' % x for x in raw), s))
    f.write('};\nconst unsigned cv_token2_count = sizeof(cv_tokens2) / sizeof(cv_tokens2[0]);\n')
json.dump([{'c': c, 'a': a, 's': s, 'd': d, 'n': n} for c, a, s, d, n in two], open(os.path.join(ROOT, 'app/internal/chain/tokens2.json'), 'w'), separators=(',', ':'), ensure_ascii=True)
print(collections.Counter(t[0] for t in out))
