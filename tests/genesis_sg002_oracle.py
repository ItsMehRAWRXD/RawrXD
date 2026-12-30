"""Independent oracle for SG002 proofs.

usage: genesis_sg002_oracle.py <genesis.exe> <work_dir>

Generates seeded graphs with invented names, runs `genesis --learn --prove`
and compares each answer with a separate reference implementation.
"""
import concurrent.futures as cf
import os, random, re, subprocess, sys

exe, work = os.path.abspath(sys.argv[1]), os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
rng = random.Random(20261230)
DIRECT, DERIVED, ABSTAIN = 1, 2, 3
NONE = 0xFFFFFFFF
used = set()


def name():
    while True:
        n = 'zq' + ''.join(rng.choice('bdfgklmnprtv') + rng.choice('aeiou') for _ in range(3))
        if n not in used:
            used.add(n)
            return n


def reference(isa, s, t):
    """Returns (class, depth, allowed intermediates)."""
    if s == t:
        return ABSTAIN, 0, set()
    if (s, t) in isa:
        return DIRECT, 1, set()
    mids = {m for (a, m) in isa if a == s and m != s and (m, t) in isa}
    return (DERIVED, 2, mids) if mids else (ABSTAIN, 0, set())


def run(*args):
    r = subprocess.run([exe, *args], capture_output=True, text=True, errors='replace', timeout=60)
    return r.returncode, r.stdout + r.stderr


def prove(path, s, t):
    rc, out = run('--learn', path, '--prove', f'is-a {s} {t}')
    f = {k: int(v) for k, v in re.findall(r'^([A-Z_0-9]+)=(\d+)\s*$', out, re.M)}
    m = re.search(r'PROOF=(\w+)', out)
    f['PROOF'] = m.group(1) if m else None
    return rc, f


failures, counts = [], {'checked': 0, 'direct': 0, 'derived': 0, 'abstain': 0, 'unknown': 0, 'unknown_abstained': 0}


def fail(msg):
    failures.append(msg)
    print('[FAIL]', msg)


def build(kind):
    n = [name() for _ in range(12)]
    isa, other = [], []
    if kind == 0:  # chains and a diamond
        isa = [(n[0], n[1]), (n[0], n[2]), (n[1], n[3]), (n[2], n[3]), (n[3], n[4]), (n[4], n[5])]
    elif kind == 1:  # cycles and a self loop
        isa = [(n[0], n[1]), (n[1], n[2]), (n[2], n[0]), (n[3], n[4]), (n[4], n[3]), (n[5], n[5]), (n[5], n[6])]
    elif kind == 2:  # non-is-a edges mixed in
        isa = [(n[0], n[1]), (n[2], n[3]), (n[4], n[5])]
        other = [(n[1], 'has', n[2]), (n[3], 'causes', n[4]), (n[5], 'requires', n[0]), (n[6], 'has', n[7]), (n[7], 'has', n[8])]
    else:  # random graph
        for _ in range(14):
            a, b = rng.sample(n, 2)
            if rng.random() < 0.7:
                if (a, b) not in isa:
                    isa.append((a, b))
            else:
                other.append((a, rng.choice(['has', 'causes', 'requires', 'calls']), b))
    lines = [f'A {a} is a {b}.' for a, b in isa] + [f'A {a} {r} a {b}.' for a, r, b in other]
    rng.shuffle(lines)
    path = os.path.join(work, f'g{kind}.txt')
    open(path, 'w').write('\n'.join(lines) + '\n')
    nodes = sorted({x for e in isa for x in e} | {x for a, _, b in other for x in (a, b)})
    return path, set(isa), nodes


cases = []
for kind in range(6):
    path, isa, nodes = build(kind)
    pairs = [(a, b) for a in nodes for b in nodes]
    by = {DIRECT: [], DERIVED: [], ABSTAIN: []}
    for a, b in pairs:
        by[reference(isa, a, b)[0]].append((a, b))
    for c, k in ((DIRECT, 6), (DERIVED, 10), (ABSTAIN, 8)):
        for a, b in rng.sample(by[c], min(k, len(by[c]))):
            cases.append((path, isa, a, b, False))
    for i in range(20):  # 120 unknown queries in total
        a, b = rng.choice(nodes), name()
        if i % 3 == 1:
            a, b = b, a
        elif i % 3 == 2:
            a = name()
        cases.append((path, isa, a, b, True))

# Concept ids are assigned in order of first appearance, so map them through direct proofs.
with cf.ThreadPoolExecutor(8) as ex:
    results = list(ex.map(lambda c: prove(c[0], c[2], c[3]), cases))

ids = {}
for (path, isa, a, b, _), (rc, f) in zip(cases, results):
    if rc == 0 and f.get('SOURCE_ID', NONE) != NONE:
        ids[(path, a)] = f['SOURCE_ID']
    if rc == 0 and f.get('TARGET_ID', NONE) != NONE:
        ids[(path, b)] = f['TARGET_ID']

LABEL = {DIRECT: 'DIRECT', DERIVED: 'DERIVED', ABSTAIN: 'ABSTAIN'}
for (path, isa, a, b, unknown), (rc, f) in zip(cases, results):
    cls, depth, mids = reference(isa, a, b)
    counts['checked'] += 1
    counts[LABEL[cls].lower()] += 1
    if unknown:
        counts['unknown'] += 1
        counts['unknown_abstained'] += f.get('RESULT_CLASS') == ABSTAIN
    tag = f'{os.path.basename(path)} {a}->{b}'
    if rc != 0 or f.get('RESULT_CLASS') != cls or f.get('PROOF_DEPTH') != depth or f.get('PROOF') != LABEL[cls]:
        fail(f'{tag}: expected {LABEL[cls]}/{depth}, got rc={rc} {f}')
        continue
    mask = {DIRECT: 4, DERIVED: 3, ABSTAIN: 0}[cls]
    if f['EVIDENCE_MASK'] != mask:
        fail(f'{tag}: evidence mask {f["EVIDENCE_MASK"]}')
    if (f['TRIPLE_INDEX1'] == NONE) != (cls == ABSTAIN) or (f['TRIPLE_INDEX2'] == NONE) != (cls != DERIVED):
        fail(f'{tag}: evidence triples {f}')
    if cls == DERIVED:
        if f['TRIPLE_INDEX1'] == f['TRIPLE_INDEX2']:
            fail(f'{tag}: both hops cite one triple')
        for m in mids:
            if (path, m) not in ids:
                ids[(path, m)] = prove(path, m, m)[1].get('SOURCE_ID')
        if f['INTERMEDIATE_ID'] not in {ids[(path, m)] for m in mids}:
            fail(f'{tag}: wrong intermediate {f["INTERMEDIATE_ID"]}')
    elif f['INTERMEDIATE_ID'] != NONE:
        fail(f'{tag}: unexpected intermediate')

# Operand longer than the 63-byte concept limit must not match its prefix.
long63 = ('zq' + 'x' * 61)
p = os.path.join(work, 'long.txt')
open(p, 'w').write(f'A {long63} is a zqlongtarget.\n')
rc, f = prove(p, long63, 'zqlongtarget')
if f.get('RESULT_CLASS') != DIRECT:
    fail(f'63-byte operand: {f}')
rc, f = prove(p, long63 + 'y', 'zqlongtarget')
if rc == 0 and f.get('RESULT_CLASS') != ABSTAIN:
    fail(f'overlong operand matched its prefix: {f}')
for bad in ('is-a onlyone', 'is-a a b c', 'causes a b'):
    if run('--learn', p, '--prove', bad)[0] == 0:
        fail(f'malformed query accepted: {bad}')

if counts['unknown'] < 100 or counts['unknown_abstained'] * 10 < counts['unknown'] * 9:
    fail('abstention rate below 90%')
if counts['derived'] < 10:
    fail('too few composed questions')
print(' '.join(f'{k}={v}' for k, v in counts.items()), f'failures={len(failures)}')
sys.exit(1 if failures else 0)
