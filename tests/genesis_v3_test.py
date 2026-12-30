"""Acceptance tests for the Genesis V3 command line.

usage: genesis_v3_test.py <suite> <genesis.exe> <work_dir> <repo> <ml64> <link> <kernel32.lib>
suite: expr | synth | snapshot | ingest | repo | e2e | ramf | engine | durable | session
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


# ---------------------------------------------------------------- RAMF store
def ramf(store, *cmds, pre=(), post=()):
    return run(*pre, *[a for c in cmds for a in ('--ramf', store, c)], *post)


def t_ramf():
    import hashlib
    s = path('store.ramf')
    ok = lambda *c, **k: (lambda r: r[1] if check(r[0] == 0, f'{c}: {r[1][-300:]}') else r[1])(ramf(s, *c, **k))
    ok('init 6 100000', 'as alice suite', 'put k one', 'put k two')
    out = ok('begin', 'put a 1', 'put b 2', 'get a', 'commit')
    check(kv(out, 'VALUE') == ['1'] and num(out, 'RAMF_VERSION') == 3, 'transaction')
    ok('begin', 'put k lost', 'abort')
    check(ramf(s, 'begin', 'put k lost')[0] == 9, 'open transaction accepted')
    check(ramf(s, 'begin', 'put k lost', 'del missing', 'commit')[0] == 9, 'failed transaction accepted')
    out = ok('get k', 'get k 1', 'rollback 1', 'get k', 'keys')
    check(kv(out, 'VALUE') == ['two', 'one', 'one'] and num(out, 'RAMF_VERSION') == 4, f'rollback: {out}')
    check('KEY a ' not in out and 'KEY k bytes=3' in out, 'rollback kept later keys')
    check('VERSION 4 parent=3 restored=1' in ok('versions'), 'rollback lineage')
    check(ramf(s, 'rollback 99')[0] == 9 and ramf(s, 'get nope')[0] == 9 and ramf(s, 'bogus')[0] == 1, 'error codes')

    # audit trail
    au = re.findall(r'^AUDIT (.*)$', ok('audit'), re.M)
    rows = [dict(f.split('=', 1) for f in a.split()) for a in au]
    check([r['op'] for r in rows] == ['write', 'write', 'write', 'write', 'commit', 'rollback'], f'audit ops {rows}')
    if len(rows) == 6:
        check(rows[0]['actor'] == 'alice' and rows[0]['provenance'] == 'suite' and rows[0]['key'] == 'k', 'audit actor')
        check(rows[0]['sha256'] == hashlib.sha256(b'one').hexdigest(), 'audit digest')
        check(re.fullmatch(r'20\d\d-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z', rows[0]['time']), 'audit time')
        check(rows[5]['arg'] == '1' and rows[5]['version'] == '4', 'audit rollback')
    check(len(re.findall('^AUDIT ', ok('audit 2'), re.M)) == 2, 'audit limit')

    # retention
    ok('incr n', 'incr n', 'incr n')
    out = ok('versions', 'audit 1')
    check(num(out, 'RAMF_VERSIONS') == 6 and num(out, 'RAMF_HEAD') == 7 and 'op=evict' in out, 'eviction')
    check(ramf(s, 'get k 1')[0] == 9, 'evicted version readable')
    check(ramf(s, 'init 3 5000')[0] == 1, 'conflicting init accepted')

    # files
    blob = bytes(random.Random(1).randrange(256) for _ in range(5000))
    write('in.bin', blob)
    ok('putfile blob in.bin', 'getfile blob out.bin')
    check(read(path('out.bin')) == blob, 'file round trip')

    # experts
    ok('expert add 1 neural language,neural net 500 77', 'expert add 2 cognitive reason,arith mind')
    out = ok('expert find language', 'expert find plan', 'expert find reason')
    check(kv(out, 'EXPERTS_FOUND') == ['1', '0', '1'], f'expert lookup {out}')
    check('EXPERT 1 name=net kind=neural caps=40' in out and 'budget=500 provenance=77' in out, 'expert fields')
    check(ramf(s, 'expert add 3 bogus arith x')[0] == 1 and ramf(s, 'expert add 3 neural warp x')[0] == 1, 'bad expert')
    out = ok('expert remove 1', 'expert find language')
    check(num(out, 'EXPERTS_FOUND') == 0, 'expert removal')
    out = ok('expert skills', 'expert find arith', pre=('--train', write('train.txt', corpus(['fadd', 'fmul']))))
    check(num(out, 'EXPERTS_REGISTERED') == 2 and 'name=fmul' in out, f'skill experts {out}')

    # real graph snapshots
    g = path('graph.ramf')
    f1 = write('f1.txt', 'A sparrow is a bird.\nA bird is an animal.\n')
    f2 = write('f2.txt', 'A trout is a fish.\nA fish is an animal.\n')
    check(ramf(g, 'savegraph g', pre=('--learn', f1))[0] == 0, 'savegraph 1')
    check(ramf(g, 'savegraph g', pre=('--learn', f2))[0] == 0, 'savegraph 2')
    prove = lambda q: num(ramf(g, 'loadgraph g', post=('--verify', '--prove', q))[1], 'RESULT_CLASS')
    check(prove('is-a trout animal') == 2 and prove('is-a sparrow animal') != 2, 'head graph')
    check(ramf(g, 'rollback 1')[0] == 0, 'graph rollback')
    check(prove('is-a sparrow animal') == 2 and prove('is-a trout animal') != 2, 'rolled back graph')
    rc, out = ramf(g, 'loadgraph g 2', post=('--save', path('plain.ramf')))
    check(rc == 0 and num(run('--load', path('plain.ramf'), '--prove', 'is-a trout animal')[1], 'RESULT_CLASS') == 2, 'export')

    # concurrent processes
    c = path('conc.ramf')
    with cf.ThreadPoolExecutor(8) as ex:
        res = list(ex.map(lambda i: ramf(c, *(['incr n'] * 10 + ['begin', f'put w{i} x', f'put v{i} y', 'commit'])), range(8)))
    check(all(r[0] == 0 for r in res), f'concurrent failure {[r[1][-200:] for r in res if r[0]]}')
    vals = sorted(int(v) for r in res for v in kv(r[1], 'VALUE'))
    check(vals == list(range(1, 81)), 'lost update')
    out = ramf(c, 'get n', 'keys', 'audit')[1]
    check(kv(out, 'VALUE') == ['80'] and num(out, 'RAMF_HEAD') == 88 and num(out, 'AUDIT_ENTRIES') == 104 + 88 - 16, 'concurrent totals')
    check(len(set(re.findall(r'pid=(\d+)', out))) >= 2, 'audit pids')

    # tampering
    data = read(s)
    for off in (40, 200, len(data) // 2, len(data) - 1):
        b = bytearray(data); b[off] ^= 1
        check(ramf(write('bad.ramf', bytes(b)), 'versions')[0] == 8, f'tamper at {off}')
    b = bytearray(data); i = b.index(b'alice'); b[i] = ord('m')
    b[88:120] = bytes(32); b[88:120] = hashlib.sha256(b).digest()
    check(ramf(write('bad.ramf', bytes(b)), 'audit')[0] == 8, 'broken audit chain accepted')
    print('ramf ok')


# ---------------------------------------------------------------- engine scripts
def eng(text, *pre):
    return run(*pre, '--engine', write('script.txt', text))


def t_engine():
    import hashlib
    def ok(text, *pre):
        rc, out = eng(text, *pre)
        check(rc == 0, f'engine failed: {out[-300:]}')
        return out

    out = ok('''# semantics and truth
teach assert likes ann bob : ann likes bob
teach assert likes cid dan : cid likes dan
parse eve likes fay
parse eve hates fay
fact a left b
fact b right c
fact d left e
fact e right f
fact a out c
fact d out f
hypothesis out left right notout 2 50
recheck
forget d out f
fact d notout f
recheck
drop out left right
recheck
''')
    check(kv(out, 'PARSED') == ['assert likes eve fay', 'unknown'], f'parse {out}')
    h = re.findall(r'^HYPOTHESIS (.*)$', out, re.M)
    check(len(h) == 2 and 'active predicted=2 support=2 refute=0' in h[0] and 'suspended predicted=2 support=1 refute=1' in h[1], f'truth {h}')
    check(kv(out, 'HYPOTHESES') == ['1', '1', '0'], 'drop')

    tr = ('--train', write('train.txt', corpus(['fadd', 'fmul', 'fmax'])))
    out = ok('candidate fadd fmul fmax\nprobe 0,0 3,5 6,2\nask\npredict 6,2\nobserve 3,5 15\npredict 6,2\nask\n', *tr)
    check(kv(out, 'ASK') == ['3,5 outcomes=3', 'none'] and kv(out, 'PREDICT') == ['undecided', '12'] and kv(out, 'SURVIVORS') == ['fmul'], f'inquiry {out}')
    check(eng('candidate fadd fmul\nprobe 3,5\nobserve 3,5 999\n', *tr)[0] == 9, 'contradiction accepted')

    out = ok('example 1,0.5 0.8,0.4\nmap 1,0.5\nroute 3 5\nfeedback 3 1 10 20\nfeedback 3 6 19 20\nroute 3 5\nroute 3 5 2\n'
             'learn xyzxyzxyzxyzxyzxyz 200\nnext xyzxy\nhypothesis out left right - 2 50\nsave ck.bin\n')
    m = [float(x) for x in (kv(out, 'MAP') or ['0,0'])[0].split(',')]
    check(abs(m[0] - 0.8) < 0.01 and abs(m[1] - 0.4) < 0.01, f'map {m}')
    check(kv(out, 'ROUTE') == ['none', '6', 'none'] and kv(out, 'NEXT') == ['z'], f'route/next {out}')
    out = ok('load ck.bin\nnext xyzxy\nroute 3 5\nrecheck\n')
    check(kv(out, 'NEXT') == ['z'] and kv(out, 'ROUTE') == ['6'] and 'HYPOTHESIS out left right' in out, f'checkpoint {out}')
    b = bytearray(read(path('ck.bin'))); b[5000] ^= 0xFF
    write('ck.bin', bytes(b))
    check(eng('load ck.bin')[0] == 8, 'corrupt checkpoint accepted')
    ok('save empty.bin\nload empty.bin')

    out = ok('var - 0.25\nvar 0 0.2,0.8\ninfer 1=1 - -\ninfer 0=1 1=1 -\ninfer 1=1 - 0=1\n'
             'cause 0.5 - 01\ncause 0.2 0 0111\nwhatif 1=1 1=1 0=0\n')
    py = 0.25 * 0.8 + 0.75 * 0.2
    p = [float(x) for x in kv(out, 'P')]
    check(len(p) == 3 and all(abs(a - b) < 1e-4 for a, b in zip(p, (py, 0.2 / py, 0.8))), f'causal {p}')
    w = kv(out, 'WHATIF')
    check(w and abs(float(w[0]) - 0.2 / 0.6) < 1e-4, f'counterfactual {w}')

    out = ok('''know ann parent bob
know bob parent cid
holds ann grand cid
derive parent parent grand
holds ann grand cid
claim a r1 b
claim b r2 c
rule r1 r2 r3
query a r3 c
query c r3 a
claim a !r1 b 800 other
query a r1 b
claim a !r1 b
query a r1 b
entity ada lovelace
entity engine
relation builds
read lovelace builds engine
read does it not builds engine
read ada builds castle
belief x r y
believe x r y src1 700
belief x r y
believe x !r y src2 600
belief x r y
world 1 1000
action open 1 0 2 0 5
action walk 2 0 4 0 5
action jump 1 0 4 0 40
goal 500 0x80 0 10
goal 501 4 0 90
plan
plan
''')
    check(kv(out, 'HOLDS') == ['unknown', 'yes'], f'depth {out}')
    q = kv(out, 'QUERY')
    check(len(q) == 4 and q[3].startswith('refuted') and q[0].startswith('supported for=700') and q[1].startswith('unknown') and q[2].startswith('contradicted'), f'query {q}')
    check(kv(out, 'READ') == ['assertion ada builds engine', 'question ada not builds engine', 'unknown-word'], f'read {kv(out, "READ")}')
    check(kv(out, 'BELIEF') == ['unknown for=0 against=0', 'supported for=700 against=0', 'contradicted for=700 against=600'], f'belief {out}')
    check(kv(out, 'PLAN') == ['open,walk'] * 2 and kv(out, 'PLAN_COST') == ['10'] * 2, f'plan {out}')

    write('ev.txt', 'evidence body')
    out = ok('propose 1 2 3 4 30000\ncheck 7 1 10 11\nevidence 9 ev.txt\nstrategy 5 8 2\nseal epi.bin\nstore st.bin\nrecords\n')
    recs = re.findall(r'^RECORD .*$', out, re.M)
    check(len(recs) == 4 and 'result=fail' in recs[1] and hashlib.sha256(b'evidence body').hexdigest() in recs[2], f'records {recs}')
    img = read(path('epi.bin'))
    digest = hashlib.sha256(img[:0x50] + bytes(32) + img[0x70:]).hexdigest()
    check(kv(out, 'CONTAINER_SHA256') == [digest], 'container digest')
    for cmd in ('unseal epi.bin', 'restore st.bin'):
        check(re.findall(r'^RECORD .*$', ok(cmd + '\nrecords\n'), re.M) == recs, cmd)
    b = bytearray(img); b[-1] ^= 1
    write('epi2.bin', bytes(b))
    check(eng('unseal epi2.bin')[0] == 8, 'tampered container accepted')
    rc, out = eng('records\nnonsense\n')
    check(rc == 1 and num(out, 'ENGINE_LINE') == 2, 'unknown command')
    check(run('--engine', path('missing'))[0] == 2, 'missing script')
    print('engine ok')


# ---------------------------------------------------------------- durability
def t_durable():
    import hashlib, time
    digest = lambda p: hashlib.sha256(read(p)).hexdigest()

    def ok(store, *c, **k):
        rc, out = ramf(store, *c, **k)
        check(rc == 0, f'{c}: {out[-300:]}')
        return out

    def kill_after(args, delay):
        p = subprocess.Popen([exe, *args], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, cwd=work)
        time.sleep(delay)
        alive = p.poll() is None
        p.kill()
        p.wait()
        return alive

    # FG151: commit is durable, abort and a killed writer leave the old state.
    s = path('tx.ramf')
    ok(s, 'begin', 'put a 0', 'put b 0', 'commit')
    before = digest(s)
    ok(s, 'begin', 'put a 1', 'put b 1', 'abort')
    check(digest(s) == before, 'abort changed the store')
    slow = write('slow.txt', ('learn ' + 'abcdefghij' * 6 + ' 5000\n') * 200)
    check(kill_after(['--ramf', s, 'begin', '--ramf', s, 'put a 9', '--engine', slow, '--ramf', s, 'commit'], 1.0), 'writer exited early')
    check(digest(s) == before, 'killed transaction changed the store')
    write('tx.ramf.ramftmp', read(s)[:300])  # debris of a commit cut short
    check(kv(ok(s, 'get a'), 'VALUE') == ['0'], 'debris disturbed the store')
    ok(s, 'begin', 'put a 1', 'put b 1', 'commit')
    check(digest(s) != before and kv(ok(s, 'get a'), 'VALUE') == ['1'], 'commit not durable')
    print(f'FG151 before={before[:16]} after={digest(s)[:16]}')
    burst = [a for i in range(2, 17) for c in ('begin', f'put a {i}', f'put b {i}', 'commit') for a in ('--ramf', s, c)]
    for d in (0.05, 0.1, 0.2, 0.3):
        kill_after(burst, d)
        v = kv(ok(s, 'begin', 'get a', 'get b', 'abort'), 'VALUE')
        check(len(v) == 2 and v[0] == v[1], f'torn state after kill: {v}')

    # FG152: readers never see half of a commit.
    r = path('read.ramf')
    ok(r, 'begin', 'put a 0', 'put b 0', 'commit')
    writes = [c for i in range(1, 16) for c in ('begin', f'put a {i}', f'put b {i}', 'commit')]
    with cf.ThreadPoolExecutor(6) as ex:
        w = ex.submit(ramf, r, *writes)
        reads = list(ex.map(lambda _: ramf(r, *(['begin', 'get a', 'get b', 'abort'] * 15)), range(10)))
    vals = [kv(o, 'VALUE') for _, o in reads]
    check(w.result()[0] == 0 and all(rc == 0 for rc, _ in reads), 'concurrent read failed')
    check(all(len(v) == 30 and v[0::2] == v[1::2] for v in vals), 'torn read')
    print(f'FG152 consistent_reads={sum(len(v) // 2 for v in vals)}')

    # FG153: committed data survives a killed process.
    k = path('keep.ramf')
    check(kill_after(['--ramf', k, 'put key kept', '--engine', slow], 1.5), 'writer exited early')
    check(kv(ok(k, 'get key'), 'VALUE') == ['kept'], 'value lost after kill')
    print('FG153 value=kept')

    # FG155: learned skills live in the versioned store.
    sk = path('skills.ramf')
    check(ramf(sk, 'saveskills skills')[0] == 9 and ramf(sk, 'loadskills skills')[0] == 9, 'empty skills accepted')
    out = ok(sk, 'begin', 'saveskills skills', 'expert skills', 'commit', pre=('--train', write('t1.txt', corpus(['fadd', 'fmul']))))
    check(num(out, 'SNAPSHOT_SKILLS') == 2 and num(out, 'RAMF_VERSION') == 1, 'skills not saved')
    out = ok(sk, 'loadskills skills', 'expert find arith', post=('--solve', 'run fmul 6 7', '--eval', 'fadd(40,2)', '--skills',
                                                              '--train', write('t2.txt', corpus(['fmax'])), '--ramf', sk, 'saveskills skills'))
    check(kv(out, 'RESULT') == ['42', '42'] and num(out, 'SKILLS') == 2 and 'name=fmul' in out, f'skills not restored: {out[-300:]}')
    check(num(ok(sk, 'loadskills skills'), 'REPLAY_SKILLS') == 3 and num(ok(sk, 'loadskills skills 1'), 'REPLAY_SKILLS') == 2, 'skill versions')
    ok(sk, 'rollback 1')
    check(num(ok(sk, 'loadskills skills'), 'REPLAY_SKILLS') == 2, 'skill rollback')
    ok(sk, 'put junk nope')
    check(ramf(sk, 'loadskills junk')[0] == 8, 'invalid skills accepted')
    print('FG155 fmul(6,7)=42 after restart')

    # FG157: the byte bound evicts the oldest versions.
    e = path('evict.ramf')
    write('blob.bin', b'q' * 3000)
    ok(e, 'init 100 10000', *[f'putfile b{i % 2} blob.bin' for i in range(20)])
    out = ok(e, 'versions', 'audit')
    sizes = [int(x) for x in re.findall(r'^VERSION .* bytes=(\d+)', out, re.M)]
    check(sizes and sum(sizes) <= 10000 and num(out, 'RAMF_HEAD') == 20 and 'op=evict' in out, f'eviction {sizes}')
    check(ramf(e, 'keys 1')[0] == 9 and 'KEY b1 ' in ok(e, 'keys'), 'eviction order')
    write('huge.bin', b'q' * 20000)
    check(ramf(e, 'putfile h huge.bin')[0] == 7, 'oversized write accepted')
    print(f'FG157 retained_bytes={sum(sizes)} limit=10000 versions={len(sizes)}')

    # FG159: damage is detected and the store comes back from its backup.
    b = path('bak.ramf')
    check(ramf(b, 'backup')[0] == 9 and ramf(b, 'recover')[0] == 9, 'empty backup or recovery accepted')
    ok(b, 'put k one', 'backup', 'put k two')
    check(read(b + '.bak') == read(b), 'backup is stale')
    check(ramf(b, 'recover')[0] == 1, 'intact store recovered')
    good = read(b)
    for dmg in (good[:200] + bytes([good[200] ^ 1]) + good[201:], good[:50], b''):
        write('bak.ramf', dmg)
        check(ramf(b, 'get k')[0] == 8, 'damage not detected')
        out = ok(b, 'recover', 'get k')
        check(num(out, 'RAMF_RECOVERED') == 2 and kv(out, 'VALUE') == ['two'], 'recovery failed')
        check(read(b) == good and read(b + '.corrupt') == dmg, 'recovered bytes differ')
    os.remove(b)
    check(num(ok(b, 'recover'), 'RAMF_RECOVERED') == 2, 'missing store not recovered')
    write('bak.ramf', b'x'); write('bak.ramf.bak', b'y')
    check(ramf(b, 'recover')[0] == 8 and read(b) == b'x', 'corrupt backup used')
    print('FG159 recovered=4 rejected=1')


# ---------------------------------------------------------------- persistence across runs
def t_session():
    j = path('session.txt')
    ses = lambda text, *pre: run(*pre, '--session', j, write('script.txt', text))

    def ok(text, *pre):
        rc, out = ses(text, *pre)
        check(rc == 0, f'session failed: {out[-300:]}')
        return out

    out = ok('know ann parent bob\nknow bob parent cid\nderive parent parent grand\nvar - 0.25\nvar 0 0.2,0.8\n'
             'claim a r1 b\nbelieve x r y src1 700\nstrategy 5 8 2\nlearn xyzxyzxyzxyzxyzxyz 200\nworld 1 1000\n'
             'action open 1 0 2 0 5\ngoal 7 2 0 9\n')
    check(num(out, 'SESSION_COMMANDS') == 12, f'journal size {out[-200:]}')
    out = ok('holds ann grand cid\ninfer 1=1 - -\nquery a r1 b\nbelief x r y\nrecords\nnext xyzxy\nplan\n')
    check(kv(out, 'HOLDS') == ['yes'] and kv(out, 'NEXT') == ['z'] and kv(out, 'PLAN') == ['open'], f'replay {out[-300:]}')
    check(abs(float((kv(out, 'P') or ['0'])[0]) - 0.35) < 1e-4 and num(out, 'RECORDS') == 1, 'replayed model')
    check(all((kv(out, x) or [''])[0].startswith('supported') for x in ('QUERY', 'BELIEF')), 'replayed beliefs')
    check(not kv(out, 'LOSS') and num(out, 'SESSION_COMMANDS') == 12, 'replay was noisy or queries were kept')
    kept = read(j)
    rc, out = ses('know cid parent dan\nnonsense\n')
    check(rc == 1 and num(out, 'ENGINE_LINE') == 2 and read(j) == kept, 'failed script changed the session')
    check(ses('restore x.bin\n')[0] == 1, 'outside file accepted in a session')
    tr = ('--train', write('train.txt', corpus(['fadd', 'fmul'])))
    ok('candidate fadd fmul\nprobe 3,5 6,2\nobserve 3,5 15\n', *tr)
    check(kv(ok('predict 6,2\n', *tr), 'PREDICT') == ['12'], 'inquiry not replayed')
    check(ses('records\n')[0] == 8, 'unreplayable session accepted')
    check(num(ok('reset\nrecords\n'), 'RECORDS') == 0 and read(j) == b'', 'reset failed')

    # The index follows changes in the tree.
    write('tree/a.c', 'int first_fn(int v) {\n    return v;\n}\n')
    ix = path('idx')
    fresh = lambda: num(run('--refresh', path('tree'), ix)[1], 'INDEX_REFRESHED')
    check(fresh() == 1 and fresh() == 0, 'initial refresh')
    write('tree/notes.txt', 'ignored')
    check(fresh() == 0, 'non-source file triggered a rebuild')
    write('tree/b.c', 'int second_fn(int v) {\n    return v;\n}\n')
    check(fresh() == 1 and run('--lookup', ix, 'second_fn')[0] == 0, 'new file missed')
    write('tree/b.c', 'int renamed_fn(int v) {\n    return v;\n}\n')
    check(fresh() == 1 and run('--lookup', ix, 'renamed_fn')[0] == 0, 'edited file missed')
    os.remove(path('tree', 'b.c'))
    check(fresh() == 1 and run('--lookup', ix, 'renamed_fn')[0] == 9, 'deleted file missed')
    write('idx/index.gix', b'broken')
    check(fresh() == 1 and run('--lookup', ix, 'first_fn')[0] == 0, 'damaged index not rebuilt')
    check(run('--refresh', path('missing'), ix)[0] == 2, 'missing root accepted')

    # One store carries knowledge and skills through restart, rollback and recovery.
    s = path('all.ramf')
    f = write('facts.txt', 'A veltrin is a quorrel.\nA quorrel is a marisco.\n')
    rc, out = ramf(s, 'as suite e2e', 'begin', 'savegraph graph', 'saveskills skills', 'expert skills', 'commit', 'backup',
                   pre=('--learn', f, *tr))
    check(rc == 0, f'combined save failed: {out[-300:]}')
    ramf(s, 'del skills')
    write('all.ramf', read(s)[:-5])
    rc, out = ramf(s, 'recover', 'rollback 1', 'loadgraph graph', 'loadskills skills',
                   post=('--prove', 'is-a veltrin marisco', '--eval', 'fmul(6, 7)'))
    check(rc == 0 and num(out, 'RESULT_CLASS') == 2 and num(out, 'RESULT') == 42, f'combined restore failed: {out[-400:]}')
    print('session ok')


{'expr': t_expr, 'synth': t_synth, 'snapshot': t_snapshot, 'ingest': t_ingest, 'repo': t_repo, 'e2e': t_e2e, 'ramf': t_ramf, 'engine': t_engine,
 'durable': t_durable, 'session': t_session}[suite]()
print(f'{suite}: failures={len(failures)}')
sys.exit(1 if failures else 0)
