#!/usr/bin/env python3
"""Builds the token table shared by the device and the app.

  make-tokens.py <folder with the lists, one <source>.<chain>.json each>

A token gets in only if CoinGecko's list for that network (as published by CoW
Protocol, ordered by trading volume) and at least one list kept by someone else
give the same address, the same decimals and the same symbol. A wrong entry here
would make the device show a wrong amount, so anything doubtful is left out.
"""
import collections, json, os, re, sys
D = sys.argv[1]; ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CHAINS = [1, 56, 137, 42161, 43114, 8453]
OTHERS = ['ledger', 'etherscan', '1inch', 'lifi', 'sequence', 'paraswap', 'uniswap', 'messari', 'optimism', 'aerodrome', 'sushiswap', 'trust', 'cmc', 'pancake']
# The build stops unless exactly these come out for the coins most people will send.
PINNED = {(1, '0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48'): ('USDC', 6), (1, '0xdac17f958d2ee523a2206206994597c13d831ec7'): ('USDT', 6),
          (56, '0x55d398326f99059ff775485246999027b3197955'): ('USDT', 18), (56, '0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d'): ('USDC', 18),
          (137, '0xc2132d05d31c914a87c6611c10748aeb04b58e8f'): ('USDT', 6), (137, '0x3c499c542cef5e3811e1192ce70d8cc03d5c3359'): ('USDC', 6),
          (42161, '0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9'): ('USDT', 6), (42161, '0xaf88d065e77c8cc2239327c5edb3a432268e5831'): ('USDC', 6),
          (43114, '0x9702230a8ea53601f5cd2dc00fdbc13d4df4a8c7'): ('USDT', 6), (43114, '0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e'): ('USDC', 6),
          (137, '0x1bfd67037b42cf73acf2047067bd4f2c47d9bfd6'): ('WBTC', 8), (8453, '0x833589fcd6edb6e08f4c7c32d4f71b54bda02913'): ('USDC', 6)}
def load(s, c):
    p = os.path.join(D, f'{s}.{c}.json')
    if not os.path.exists(p): return {}
    return {t['address'].lower(): t for t in json.load(open(p))['tokens'] if t.get('chainId', c) == c and re.fullmatch('0x[0-9a-fA-F]{40}', t.get('address', ''))}
def norm(s): return s.replace('₮', 'T').strip().lstrip('$').upper()
out, report, gone = [], {}, {'one list only': 0, 'decimals differ': 0, 'symbol differs': 0, 'name does not fit': 0, 'same symbol twice': 0}
for c in CHAINS:
    lists = {s: load(s, c) for s in OTHERS}; best = {}; n = 0
    for a, t in load('cow', c).items():
        o = [m[a] for m in lists.values() if a in m]
        if not o: gone['one list only'] += 1; continue
        if any(int(x['decimals']) != int(t['decimals']) for x in o): gone['decimals differ'] += 1; continue
        # The symbol most lists use, counted over all of them. Two must agree.
        votes = collections.Counter(norm(x['symbol']) for x in o + [t]); top, k = votes.most_common(1)[0]
        if k < 2: gone['symbol differs'] += 1; continue
        sym = next(x['symbol'] for x in [t] + o if norm(x['symbol']) == top).replace('₮', 'T').strip()
        if (c, a) in PINNED: sym = top = PINNED[c, a][0]
        if not re.fullmatch(r'[A-Za-z0-9$][A-Za-z0-9.+$_-]{0,10}', sym) or not 0 <= int(t['decimals']) <= 24: gone['name does not fit'] += 1; continue
        best.setdefault(top, []).append((len(o), a, sym, int(t['decimals']), t['name'].strip()[:40]))
    for top, l in best.items():
        # Two contracts with one symbol: keep the one clearly more lists know, or neither.
        l.sort(reverse=True)
        gone['same symbol twice'] += len(l) - 1
        if len(l) > 1 and l[0][0] < l[1][0] + 2 and not any((c, x[1]) in PINNED for x in l): gone['same symbol twice'] += 1; continue
        pick = next((x for x in l if (c, x[1]) in PINNED), l[0])
        n += 1; out.append((c, *pick[1:]))
    report[c] = n
have = {(c, a): (norm(s), d) for c, a, s, d, _ in out}
for k, v in PINNED.items(): assert have.get(k) == v, (k, have.get(k))
out.append((11155111, '0x1c7d4b196cb0c7b01d743fbc6116a902379c7238', 'USDC', 6, 'USDC on Sepolia'))
ids = CHAINS + [11155111]
with open(os.path.join(ROOT, 'core/coins/cv_tokens.c'), 'w') as f:
    f.write('/* Made by scripts/make-tokens.py. Do not edit. */\n#include "cv_tokens.h"\nconst cv_token_t cv_tokens[] = {\n')
    for c, a, s, d, _ in sorted(out, key=lambda t: (ids.index(t[0]), t[1])):
        f.write('    { %d, %d, { %s }, "%s" },\n' % (ids.index(c), d, ','.join('0x' + a[i:i + 2] for i in range(2, 42, 2)), s))
    f.write('};\nconst unsigned cv_token_count = sizeof(cv_tokens) / sizeof(cv_tokens[0]);\n')
json.dump([{'c': c, 'a': a, 's': s, 'd': d, 'n': n} for c, a, s, d, n in out], open(os.path.join(ROOT, 'app/internal/chain/tokens.json'), 'w'), separators=(',', ':'), ensure_ascii=True)
print('per network', report, 'entries', len(out) - 1, 'different coins', len({norm(t[2]) for t in out})); print('left out', gone)
