"""Acceptance tests for the Genesis V3 command line.

usage: genesis_v3_test.py <suite> <genesis.exe> <work_dir> <repo> <ml64> <link> <kernel32.lib>
suite: expr | synth | snapshot | ingest | repo | e2e
"""
import concurrent.futures as cf
import ctypes, os, random, re, shutil, struct, subprocess, sys

suite = sys.argv[1]
exe, work, repo, ml64, link, k32 = (os.path.abspath(a) for a in sys.argv[2:8])
work = os.path.join(work, 'v3_' + suite)
shutil.rmtree(work, ignore_errors=True)
os.makedirs(work)
M64 = (1 << 64) - 1
failures = []


def check(ok, msg):
    if not ok:
        failures.append(msg)
        print('[FAIL]', msg)
    return ok


def run(*args, timeout=300):
    r = subprocess.run([exe, *args], capture_output=True, text=True, errors='replace', timeout=timeout, cwd=work)
    return r.returncode, r.stdout + r.stderr


def kv(out, key):
    return re.findall(rf'^{key}=([^\r\n]*)', out, re.M)


def num(out, key):
    v = kv(out, key)
    return int(v[0]) if v else -1


def path(*p):
    return os.path.join(work, *p)


def write(name, text):
    p = path(name)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, 'wb') as f:
        f.write(text if isinstance(text, bytes) else text.encode())
    return p


def read(p):
    with open(p, 'rb') as f:
        return f.read()


# ---------------------------------------------------------------- expressions
LO, HI = -(1 << 63), (1 << 63) - 1


class Err(Exception):
    pass


def fit64(v):
    if not LO <= v <= HI:
        raise Err
    return v


def ref(e):
    if isinstance(e, int):
        return e
    op = e[0]
    if op == 'neg':
        return fit64(-ref(e[1]))
    a, b = ref(e[1]), ref(e[2])
    if op in '/%' and b == 0:
        raise Err
    if op == '+': return fit64(a + b)
    if op == '-': return fit64(a - b)
    if op == '*': return fit64(a * b)
    if op in '/%':
        q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
        return fit64(q) if op == '/' else a - q * b
    return min(a, b) if op == 'min' else max(a, b)


def gen(rng, d):
    if d == 0 or rng.random() < 0.2:
        return rng.choice([rng.randint(0, 20), rng.randint(0, 100000), rng.randint(0, HI)]) if rng.random() < 0.1 else rng.randint(0, 50)
    op = rng.choice(['+', '-', '*', '/', '%', 'neg', 'min', 'max'])
    return (op, gen(rng, d - 1)) if op == 'neg' else (op, gen(rng, d - 1), gen(rng, d - 1))


PREC = {'+': 1, '-': 1, '*': 2, '/': 2, '%': 2}


def show(e, ctx=0):
    if isinstance(e, int):
        return str(e)
    op = e[0]
    if op == 'neg':
        return '(-' + show(e[1], 3) + ')'
    if op in ('min', 'max'):
        return f'{op}({show(e[1])}, {show(e[2])})'
    p = PREC[op]
    s = f'{show(e[1], p)} {op} {show(e[2], p + 1)}'
    return f'({s})' if p < ctx else s


def t_expr():
    good = {'2+3*4': 14, '(2+3)*4': 20, '-5+2': -3, '2*-3': -6, '--3': 3, '10-2-3': 5, '100/10/5': 2,
            '-7/2': -3, '-7%3': -1, '7%3': 1, 'min(20,9)': 9, 'max(5,3,11)': 11, 'min 20 9': 9,
            'add(2,mul(3,4))': 14, 'abs(-9)': 9, '9223372036854775807': HI, '-9223372036854775807-1': LO,
            '(' * 30 + '1' + ')' * 30: 1}
    bad = ['', ' ', '2+', '*2', '(2+3', '2+3)', 'min(20,9', 'min(20 9)', 'min(,2,3)', 'min(2,3,)', '2 3', 'abc',
           'foo(1)', '1/0', '1%0', '(4-4)/(2-2)', '9223372036854775807+1', '9223372036854775808',
           '(-9223372036854775807-1)/-1', '4611686018427387904*2', '-(-9223372036854775807-1)',
           '(' * 200 + '1' + ')' * 200, '-' * 200 + '1', '1+' * 3000 + '1', 'min(1,2,3,4,5,6,7,8,9)']
    rng = random.Random(147)
    for _ in range(400):
        e = gen(rng, 4)
        try:
            good[show(e)] = ref(e)
        except Err:
            bad.append(show(e))
    items = list(good.items())
    batches = [items[i:i + 20] for i in range(0, len(items), 20)]

    def batch(b):
        rc, out = run(*[a for s, _ in b for a in ('--eval', s)])
        got = [int(v) for v in kv(out, 'RESULT')]
        check(rc == 0 and got == [v for _, v in b], f'batch {b[:3]} rc={rc} got={got[:3]}')

    def reject(s):
        rc, out = run('--eval', s)
        check(0 < rc < 256 and not kv(out, 'RESULT'), f'accepted or crashed on {s[:60]!r} rc={rc}')

    with cf.ThreadPoolExecutor(8) as ex:
        list(ex.map(batch, batches))
        list(ex.map(reject, bad))
    print(f'expr evaluated={len(good)} rejected={len(bad)}')


# ---------------------------------------------------------------- synthesis
FUNCS = {
    'fmin': min, 'fmax': max, 'fadd': lambda x, y: (x + y) & M64, 'fsub': lambda x, y: (x - y) & M64,
    'fmul': lambda x, y: (x * y) & M64, 'fstep': lambda x, y: (x + x * y) & M64,
}
TRAIN = [(2, 3), (9, 4), (5, 5), (0, 7), (12, 6)]
TEST = [(7, 9), (30, 8), (1, 8)]
STEP = ([(2, 3), (4, 2), (0, 7), (5, 5)], [(7, 9), (1, 8)])


def corpus(names):
    s = ''
    for n in names:
        tr, te = STEP if n == 'fstep' else (TRAIN, TEST)
        s += f'skill {n}\n' + ''.join(f'train {x} {y} {FUNCS[n](x, y)}\n' for x, y in tr)
        s += ''.join(f'test {x} {y} {FUNCS[n](x, y)}\n' for x, y in te)
    return s


def tool(*a):
    r = subprocess.run(a, capture_output=True, text=True, errors='replace', cwd=work)
    if r.returncode:
        raise SystemExit(f'[FAIL] {a[0]}: {r.stdout}{r.stderr}')


def assemble(src):
    obj = src[:-4] + '.obj'
    tool(ml64, '/nologo', '/c', '/W3', '/WX', '/Fo' + obj, src)
    return obj


def native(src):
    dll = src[:-4] + '.dll'
    tool(link, '/nologo', '/DLL', '/NOENTRY', '/NODEFAULTLIB', '/EXPORT:genesis_generated', '/OUT:' + dll, assemble(src))
    lib = ctypes.CDLL(dll)
    f = lib.genesis_generated
    f.restype, f.argtypes = ctypes.c_uint64, [ctypes.c_uint64, ctypes.c_uint64]
    return lib, f


def unload(lib):
    ctypes.windll.kernel32.FreeLibrary(ctypes.c_void_p(lib._handle))


def inputs():
    b = [0, 1, 2, 7, (1 << 63) - 1, 1 << 63, M64 - 1, M64]
    for x in b:
        for y in b:
            yield x, y
    s = 0xD1342543DE82EF95

    def nxt(v):
        v ^= (v << 13) & M64
        v ^= v >> 7
        return v ^ ((v << 17) & M64)
    for _ in range(10000):
        x = nxt(s)
        s = nxt(x)
        yield x, s


def t_synth():
    c = write('train.txt', corpus(FUNCS))
    rc, out = run('--train', c, *[a for n in FUNCS for a in ('--emit', n, path(n + '.asm'))])
    if not check(rc == 0, f'training failed: {out[-400:]}'):
        return
    check(len(kv(out, 'PROGRAM')[-1].split()) >= 5, 'multi-step program too short')
    host = assemble(shutil.copy(os.path.join(repo, 'src/asm/genesis/v3/test_generated.asm'), path('host.asm')))
    tool(link, '/nologo', '/SUBSYSTEM:CONSOLE', '/ENTRY:mainCRTStartup', '/NODEFAULTLIB', '/OUT:' + path('host.exe'),
         host, assemble(path('fmin.asm')), k32)
    r = subprocess.run([path('host.exe')], capture_output=True, text=True)
    check(r.returncode == 0 and 'GENERATED_CHECKS=10064' in r.stdout, f'legacy host rc={r.returncode}')
    print(f'legacy host: {r.stdout.strip()}')
    tool(link, '/nologo', '/SUBSYSTEM:CONSOLE', '/ENTRY:mainCRTStartup', '/NODEFAULTLIB', '/OUT:' + path('wrong.exe'),
         host, assemble(path('fmax.asm')), k32)
    check(subprocess.run([path('wrong.exe')]).returncode == 21, 'legacy host accepted wrong code')
    for n, f in FUNCS.items():
        lib, g = native(path(n + '.asm'))
        ok = sum(g(x, y) == f(x, y) for x, y in inputs())
        unload(lib)
        print(f'{n}: {ok}/10064')
        check(ok == 10064, f'{n} passed {ok}/10064')
    # mul3 from the FG145 description.
    c = write('mul3.txt', 'skill mul3 1\ntrain 2 0 6\ntrain 5 0 15\ntrain 7 0 21\ntest 11 0 33\n')
    rc, out = run('--train', c, '--emit', 'mul3', path('mul3.asm'))
    if check(rc == 0, f'mul3 failed: {out[-300:]}'):
        lib, g = native(path('mul3.asm'))
        check(g(14, 0) == 42, 'mul3 wrong')
        unload(lib)
    c = write('rev.txt', 'skill r\ntrain 3 5 3\ntrain 2 9 2\ntest 21 55 21\ncheck 100 20 20\n')
    rc, out = run('--train', c, '--solve', 'run r 50 10')
    check(rc == 0 and num(out, 'REVISIONS') == 1 and num(out, 'RESULT') == 10, 'revision through CLI failed')
    c = write('bad.txt', 'skill b\ntrain 3 5 8\ntrain 2 9 11\ntest 4 4 100\n')
    check(run('--train', c)[0] != 0, 'failed validation accepted')
    check(run('--train', write('junk.txt', 'skill b\ntrain 1 2\n'))[0] != 0, 'malformed training accepted')
    check(run('--emit', 'nope', path('n.asm'))[0] != 0, 'unknown skill emitted')


# ---------------------------------------------------------------- snapshots
def fnv(b):
    h = 0xCBF29CE484222325
    for x in b:
        h = ((h ^ x) * 0x100000001B3) & M64
    return h


def resum(b):
    b = bytearray(b)
    b[24:32] = struct.pack('<Q', fnv(b[:24] + b[32:]))
    return bytes(b)


def t_snapshot():
    c = write('train.txt', corpus(FUNCS))
    snap = path('skills.bin')
    q = [a for n in FUNCS for a in ('--solve', f'run {n} 123 456', '--solve', f'run {n} {M64} 3')]
    q += ['--solve', 'chain 5 3 fadd fmul fstep', '--eval', 'fadd(40,2)']
    rc, a = run('--train', c, '--snapshot', snap, *q, '--emit', 'fstep', path('a.asm'))
    if not check(rc == 0, f'snapshot failed: {a[-300:]}'):
        return
    data = read(snap)
    magic, ver, cnt, size, _, s = struct.unpack('<8sIIIIQ', data[:32])
    check(magic == b'GSKILLS1' and ver == 1 and cnt == len(FUNCS) and size == cnt * 128 == len(data) - 32, 'bad header')
    check(s == fnv(data[:24] + data[32:]), 'bad checksum')
    check(not [f for f in os.listdir(work) if f.endswith('.tmp')], 'temporary file left behind')
    rc, b = run('--replay', snap, *q, '--emit', 'fstep', path('b.asm'))
    check(rc == 0 and num(b, 'REPLAY_SKILLS') == len(FUNCS), 'replay failed')
    want = [str(f(x, y)) for f in FUNCS.values() for x, y in ((123, 456), (M64, 3))] + [str(24 + 24 * 3), '42']
    check(kv(a, 'RESULT') == want and kv(b, 'RESULT') == want, 'replayed results differ')
    check(read(path('a.asm')) == read(path('b.asm')), 'replayed source differs')

    def patch(off, fmt, v):
        d = bytearray(data)
        struct.pack_into(fmt, d, off, v)
        return resum(d)
    broken = {'empty': b'', 'short': data[:20], 'truncated': data[:-1], 'extended': data + b'\0',
              'flipped': data[:80] + bytes([data[80] ^ 1]) + data[81:], 'version': patch(8, '<I', 2),
              'count': patch(12, '<I', 1000), 'opcode': patch(32 + 44, '<I', 99),
              'length': patch(32 + 36, '<I', 50), 'underflow': patch(32 + 44, '<I', 3),
              'arity': patch(32 + 34, '<H', 7), 'name': resum(data[:32] + b'A' * 32 + data[64:]),
              'duplicate': resum(data[:160] + data[32:160] + data[288:])}
    for n, d in broken.items():
        rc, out = run('--replay', write(n + '.bin', d))
        check(rc == 8 and not kv(out, 'REPLAY_SKILLS'), f'{n} snapshot not rejected (rc={rc})')
    check(run('--replay', path('missing.bin'))[0] == 2, 'missing snapshot')
    check(run('--snapshot', path('none.bin'))[0] != 0, 'empty snapshot written')
    print(f'snapshot skills={cnt} results={len(want)} rejected={len(broken)}')


# ---------------------------------------------------------------- ingestion
CEILING = 64 << 20


def rels(out):
    return kv_lines(out, 'REL ')


def kv_lines(out, p):
    return [l[len(p):] for l in out.splitlines() if l.startswith(p)]


def t_ingest():
    root = path('tree')
    for d in range(30):
        for f in range(10):
            i = d * 10 + f
            body = ''.join(f'int fn_{i}_{k}(int v) {{\n    return fn_{(i + 1) % 300}_{k}(v) + shared_limit;\n}}\n' for k in range(40))
            write(f'tree/d{d}/f{f}.c', body)
    write('tree/big.py', ''.join(f'def py_{i}(a):\n    return helper_call(a)\n' for i in range(5000)))
    write('tree/m.asm', 'alpha_proc PROC\n    call beta_proc ; call ghost_proc\n    mov rax, gamma_value\nalpha_proc ENDP\n')
    write('tree/long.c', 'int long_fn() { return 0; }' + ' ' * 200000 + '\nint after_long() {\n}\n')
    for hidden in ('.git', 'build', 'nested', 'cmakeout', 'node_modules'):
        write(f'tree/{hidden}/h.c', 'int hidden_sym() {\n}\n')
    write('tree/nested/.git', 'gitdir: elsewhere')
    write('tree/cmakeout/CMakeCache.txt', '')
    write('outside/o.c', 'int hidden_sym() {\n}\n')
    subprocess.run(['cmd', '/c', 'mklink', '/J', path('tree', 'link'), path('outside')], check=True, capture_output=True)
    write('tree/bin.c', b'int hidden_sym() {\n}\n\0\0\0')
    write('tree/notes.txt', 'int hidden_sym() {}')
    ix = path('tree', 'idx')
    rc, out = run('--ingest', root, ix)
    os.rmdir(path('tree', 'link'))
    if not check(rc == 0, f'ingest failed: {out[-300:]}'):
        return
    check(num(out, 'INGEST_FILES') == 303, f'files={num(out, "INGEST_FILES")}')
    check(num(out, 'INGEST_DEFINES') == 17002, f'defines={num(out, "INGEST_DEFINES")}')
    for k, v in (('GIT', 1), ('BUILD', 3), ('WORKTREE', 1), ('DEPENDENCIES', 1), ('REPARSE', 1), ('BINARY', 1), ('NONSOURCE', 1)):
        check(num(out, 'SKIPPED_' + k) == v, f'SKIPPED_{k}={num(out, "SKIPPED_" + k)}')
    check(0 < num(out, 'INGEST_PEAK_BYTES') < CEILING, 'memory ceiling exceeded')
    rc, out = run('--lookup', ix, 'fn_7_3')
    check(rc == 0 and 'd0/f7.c:10 defines fn_7_3' in rels(out) and 'd0/f6.c:11 fn_6_3 calls fn_7_3' in rels(out), f'lookup: {rels(out)}')
    check(num(out, 'LOOKUP_PAGES_READ') <= 4 and num(out, 'LOOKUP_GRAPH_LINKED') == 1, 'lookup read too much or unlinked')
    rc, out = run('--lookup', ix, 'helper_call')
    check(num(out, 'LOOKUP_CALLS') == 5000, 'calls lost across chunks')
    rc, out = run('--lookup', ix, 'shared_limit')
    check(num(out, 'LOOKUP_REFERENCES') == 12000, f'references={num(out, "LOOKUP_REFERENCES")}')
    rc, out = run('--lookup', ix, 'beta_proc', '--lookup', ix, 'gamma_value', '--lookup', ix, 'after_long')
    check(rels(out) == ['m.asm:2 alpha_proc calls beta_proc', 'm.asm:3 alpha_proc references gamma_value', 'long.c:2 defines after_long'], f'{rels(out)}')
    for s in ('hidden_sym', 'ghost_proc'):
        check(run('--lookup', ix, s)[0] == 9, f'{s} should be absent')
    for f in os.listdir(ix):
        if f.startswith('shard-'):
            d = bytearray(read(os.path.join(ix, f)))
            for o in range(30, len(d), 32768):
                d[o] ^= 0xFF
            write(os.path.join('tree', 'idx', f), bytes(d))
    check(run('--lookup', ix, 'fn_7_3')[0] == 8, 'corrupt shard accepted')
    check(run('--ingest', path('missing'), path('ix2'))[0] == 2, 'missing root accepted')
    print('ingest tree ok')


def t_repo():
    ix = path('idx')
    rc, out = run('--ingest', repo, ix, timeout=3000)
    for l in out.splitlines():
        if l.startswith(('INGEST_', 'SKIPPED_')):
            print(l)
    if not check(rc == 0, f'ingest failed: {out[-300:]}'):
        return
    check(0 < num(out, 'INGEST_PEAK_BYTES') < CEILING, 'memory ceiling exceeded')
    check(num(out, 'INGEST_FILES') > 100 and num(out, 'INGEST_DEFINES') > 8192, 'too little ingested')
    for sym, kind, where in (('Genesis_LearnText', 'defines', 'src/asm/genesis/genesis_learn.asm'),
                             ('Genesis_QueryProof', 'calls', 'src/asm/genesis/genesis_main.asm'),
                             ('gv3_eval', 'defines', 'src/asm/genesis/v3/gv3_eval.c')):
        rc, out = run('--lookup', ix, sym)
        check(rc == 0 and any(r.startswith(where + ':') and f' {kind} {sym}' in r for r in rels(out)), f'{sym}: {rels(out)[:5]}')
        print(f'{sym}: defines={num(out, "LOOKUP_DEFINES")} calls={num(out, "LOOKUP_CALLS")} pages={num(out, "LOOKUP_PAGES_READ")}')
    shutil.rmtree(ix, ignore_errors=True)


# ---------------------------------------------------------------- end to end
def t_e2e():
    facts = write('facts.txt', 'A sparrow is a bird.\nA bird is an animal.\nThe quillon engine runs on liquid helium today.\n')
    write('src/lib.c', 'int scale_value(int v) {\n    return v * 2;\n}\nint main_loop(int v) {\n    return scale_value(v);\n}\n')
    c = write('train.txt', corpus(['fstep', 'fadd']))
    snap, ix = path('s.bin'), path('idx')
    rc, out = run('--learn', facts, '--prove', 'is-a sparrow animal', '--ingest', path('src'), ix,
                  '--lookup', ix, 'scale_value', '--train', c, '--solve', 'run fstep 6 7', '--snapshot', snap,
                  '--emit', 'fstep', path('one.asm'))
    if not check(rc == 0, f'first process failed: {out[-400:]}'):
        return
    check(num(out, 'RESULT_CLASS') == 2, 'proof failed')
    check('lib.c:5 main_loop calls scale_value' in rels(out), 'lookup failed')
    first = num(out, 'RESULT')
    rc, out = run('--replay', snap, '--solve', 'run fstep 6 7', '--emit', 'fstep', path('two.asm'),
                  '--eval', 'fadd(2,3)*4', '--chat', facts, 'is sparrow a bird?', '--verify')
    if not check(rc == 0, f'second process failed: {out[-400:]}'):
        return
    check(first == num(out, 'RESULT') == 48, 'replay mismatch')
    check(kv(out, 'RESULT')[1:] == ['20'], 'eval mismatch')
    check(num(out, 'CHAT_STATUS') == 1 and 'sparrow is bird' in kv(out, 'ANSWER')[0], 'chat mismatch')
    check(read(path('one.asm')) == read(path('two.asm')), 'source mismatch')
    lib, g = native(path('two.asm'))
    check(g(6, 7) == 48 and g(100, 1000) == 100100, 'native result wrong')
    unload(lib)
    for a in (['--eval'], ['--emit', 'x'], ['--solve', 'bogus 1'], ['--chat', path('nope'), 'q'], ['--lookup', ix, 'zzz']):
        check(run(*a)[0] != 0, f'{a} succeeded')
    rng = random.Random(3)
    rot = lambda g: ''.join(g[(7 - x) * 8 + y] for y in range(8) for x in range(8))
    g = [''.join(str(rng.randrange(1, 6)) for _ in range(64)) for _ in range(4)]
    pairs = [f'{a}>{rot(a)}' for a in g[:3]]
    prog = (struct.pack('<8I', 3, 0, 0, 0, 1, 0, 5, 0)).ljust(64, b'\0')
    raw = write('raw.bin', prog + struct.pack('<2Q', 6, 7))
    rc, out = run('--solve', 'fit 2,3,5 4,4,8 | 10,1,11', '--solve', f'grid {pairs[0]} {pairs[1]} | {pairs[2]} {g[3]}',
                  '--solve', 'plan 0 3 4 0,2,1,8 0,5,3,6 0,5,0,2', '--solve', 'next xyzxyzxyzxyzxyzxyz xyzxy',
                  '--solve', f'raw 1 {raw} 8 {path("raw.out")}', '--chat', facts, 'calc 6 7 * 2 -',
                  '--chat', facts, 'what does the quillon engine run on')
    check(rc == 0, f'solve requests failed: {out[-400:]}')
    check(kv(out, 'PROGRAM') == ['x y add'], f'fit: {kv(out, "PROGRAM")}')
    check(kv(out, 'GRID') == [rot(g[3])], 'grid mismatch')
    check(num(out, 'ACTION') == 5, 'plan mismatch')
    check(kv(out, 'NEXT') == ['z'], 'next mismatch')
    check(os.path.isfile(path('raw.out')) and read(path('raw.out')) == struct.pack('<Q', 42), 'raw mismatch')
    check(kv(out, 'CHAT_STATUS') == ['3', '2'] and kv(out, 'ANSWER')[:1] == ['40'], f'chat: {kv(out, "ANSWER")}')
    print('e2e ok')


{'expr': t_expr, 'synth': t_synth, 'snapshot': t_snapshot, 'ingest': t_ingest, 'repo': t_repo, 'e2e': t_e2e}[suite]()
print(f'{suite}: failures={len(failures)}')
sys.exit(1 if failures else 0)
