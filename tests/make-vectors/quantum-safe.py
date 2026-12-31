"""Picks NIST's own test cases (ACVP) for the quantum-safe algorithms used here and
writes tests/pq-vectors.txt. Usage: quantum-safe.py <folder with NIST's files>
The files are internalProjection.json of SLH-DSA-sigVer-FIPS205 and
ML-KEM-encapDecap-FIPS203 in github.com/usnistgov/ACVP-Server, gen-val/json-files,
saved as <algorithm>.json."""
import json, os, sys
d = sys.argv[1]; out = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'pq-vectors.txt'), 'w')
load = lambda n: json.load(open(os.path.join(d, n + '.json')))['testGroups']
h = lambda x: x.lower() or '-'
print('# From NIST ACVP-Server, see tests/make-vectors/quantum-safe.py\n# slh <case> <good 1, bad 0> <key> <context> <message> <signature>', file=out)
g = [g for g in load('SLH-DSA-sigVer-FIPS205') if (g['parameterSet'], g['signatureInterface'], g.get('preHash')) == ('SLH-DSA-SHA2-128s', 'external', 'pure')][0]
bad = {}
for t in sorted(g['tests'], key=lambda t: len(t['message'])):        # both good ones, and one of each way to be bad
    if t['testPassed'] or t['reason'] not in bad:
        bad[t['reason']] = 1
        print('slh', t['tcId'], int(t['testPassed']), h(t['pk']), h(t.get('context', '')), h(t['message']), h(t['signature']), file=out)
print('# kem <case> <key> <random> <ciphertext> <secret>', file=out)
for g in load('ML-KEM-encapDecap-FIPS203'):
    if g['parameterSet'] != 'ML-KEM-768': continue
    if g['function'] == 'encapsulation':
        for t in g['tests'][:6]: print('kem', t['tcId'], h(t['ek']), h(t['m']), h(t['c']), h(t['k']), file=out)
    if g['function'] == 'encapsulationKeyCheck':
        print('# kemkey <case> <valid 1, not 0> <key>', file=out)
        for t in g['tests'][:6]: print('kemkey', t['tcId'], int(t['testPassed']), h(t['ek']), file=out)
