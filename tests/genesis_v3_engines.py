"""Externally checked cases for the recovered Genesis V3 engines.

usage: genesis_v3_engines.py <rawrxd_genesis_v3_api.dll> <work_dir>
Each case supplies its own inputs and compares the engine's answer with an
expectation computed here, independently of the engines' built-in self-tests.
"""
import ctypes as C
import hashlib, math, os, random, struct, sys, threading, traceback

lib = C.CDLL(os.path.abspath(sys.argv[1]))
work = os.path.abspath(sys.argv[2])
os.makedirs(work, exist_ok=True)
rng = random.Random(3)


def call(name, *a, rt=C.c_int):
    fn = getattr(lib, name)
    fn.restype = rt
    conv = []
    for x in a:
        if isinstance(x, int): x = C.c_uint64(x & (2**64 - 1))
        elif isinstance(x, bytes): x = C.c_char_p(x)
        elif isinstance(x, float): x = C.c_float(x)
        conv.append(x)
    return fn(*conv)


def buf(n, data=b''):
    b = C.create_string_buffer(max(n, len(data) + 8, 64))
    C.memmove(b, data, len(data))
    return b


def dw(*v, n=0):
    return buf(n, struct.pack(f'<{len(v)}I', *v))


def get(b, n, off=0, fmt='I'):
    return struct.unpack_from(f'<{n}{fmt}', b.raw, off)


A = C.addressof


def prog(*ops):
    ins = b''.join(struct.pack('<II', o, 0) for o in ops)
    return (struct.pack('<II', len(ops), 0) + ins).ljust(64, b'\0')


def solve(op, data, nout):
    i, o = buf(len(data), data), buf(nout)
    r = call('genesis_solve', buf(32, struct.pack('<4I2Q', op, len(data), nout, 0, A(i), A(o))))
    return r, o.raw[:nout]


# ------------------------------------------------------------ core engines
def expressions():
    o = buf(104)
    assert call('ExprParse', b'min(20,9)', o, 104) == 1
    assert o.value == b'min' and get(o, 2, 32, 'H') == (3, 2) and get(o, 2, 36, 'Q') == (20, 9)
    assert call('ExprParse', 0, o, 104) == 0 and call('ExprParse', b'1', 0, 104) == 0
    assert call('ExprParse', b'1', o, 100) == 0
    for s in (b'', b'  ', b'min(20,9', b'min 20,9)', b'min(,2)', b'min(2,)', b'min(2 3)', b'min(2))', b'x' * 40 + b'(1)', b'18446744073709551616'):
        assert call('ExprParse', s, o, 104) == 0, s
    v = C.c_int64()
    assert call('gv3_eval', b'2+3*4', 0, C.byref(v)) == 0 and v.value == 14
    assert call('gv3_eval', 0, 0, C.byref(v)) != 0


def synthesis():
    p = buf(64, prog(0, 1, 5, 2, 3))
    out = buf(4096)
    n = call('gd_emit_masm', p, 64, out, 4096)
    assert n == len(out.value) and b'imul rax, r10' in out.value and b'mov rax, 000000000h' in out.value
    assert call('gd_emit_masm', p, 64, out, n) == 0 and out.value == b''
    assert call('gd_emit_masm', p, 64, out, n + 1) == n
    assert call('gd_emit_masm', p, 64, 0, 100) == 0
    assert call('gd_emit_masm', buf(64, prog(3)), 64, out, 4096) == 0


def skills():
    reg = buf(8 + 256 * 128)
    p = buf(64, prog(0, 1, 3))
    for i in range(256):
        assert call('SkillRegister', reg, b's%d' % i, p, 2) == 1
    assert call('SkillRegister', reg, b'extra', p, 2) == 2
    assert call('SkillRegister', reg, b'x' * 32, p, 2) == 0 and call('SkillRegister', reg, b'a', p, 3) == 0
    args, out = buf(16, struct.pack('<2Q', 40, 2)), C.c_uint64()
    assert call('SkillDispatch', reg, b's255', args, 2, C.byref(out)) == 1 and out.value == 42
    assert call('SkillDispatch', reg, b's255', args, 1, C.byref(out)) == 0
    snap = C.c_wchar_p(os.path.join(work, 'skills.bin'))
    assert call('SkillRamfSave', reg, snap) == 1
    other = buf(8 + 256 * 128)
    assert call('SkillRegister', other, b'keep', p, 2) == 1
    before = other.raw
    data = bytearray(open(snap.value, 'rb').read())
    data[100] ^= 1
    open(snap.value, 'wb').write(data)
    assert call('SkillRamfLoad', other, snap) == 2 and other.raw == before


def abstraction():
    rot = lambda g: bytes(g[(7 - x) * 8 + y] for y in range(8) for x in range(8))
    grids = [bytes(rng.randrange(1, 6) for _ in range(64)) for _ in range(4)]
    d = bytearray(2056)
    struct.pack_into('<2I', d, 0, 2, 1)
    for off, g in zip((8, 136, 1032), grids):
        d[off:off + 128] = g + rot(g)
    r, sk = solve(2, bytes(d), 648)
    assert r == 1
    assert solve(3, sk + grids[3], 64) == (1, rot(grids[3]))
    r, sk2 = solve(4, sk + sk, 648)
    assert r == 1 and solve(3, sk2 + grids[3], 64) == (1, rot(rot(grids[3])))
    d[1032 + 64] ^= 1
    assert solve(2, bytes(d), 648)[0] == -3


def neural():
    t = b'xyzxyzxyzxyzxyzxyz'
    m = (C.c_float * 3)()
    assert call('gn_init', 777, 212376) == 1
    assert call('gn_eval', t, len(t), m) == 1
    before = m[0]
    for _ in range(200):
        assert call('gn_train', t, len(t), 0.01, m) == 1
    assert call('gn_eval', t, len(t), m) == 1 and m[0] < before / 2 and m[1] > 0.8
    r, o = solve(5, b'xyzxy', 1156)
    assert r == 1 and struct.unpack_from('<I', o)[0] == ord('z')
    assert abs(sum(struct.unpack_from('<256f', o, 4)) - 1) < 1e-3
    snap = buf(212376)
    assert call('gn_state_export', snap, 212376) == 1
    call('gn_init', 5, 212376)
    assert call('gn_state_import', snap, 212376) == 1
    assert solve(5, b'xyzxy', 1156)[1] == o
    C.memset(A(snap) + 1000, 0x55, 1)
    assert call('gn_state_import', snap, 212376) == 0


def crc64():
    def ref(b):
        c = 0
        for x in b:
            c ^= x << 56
            for _ in range(8):
                c = ((c << 1) ^ 0x42F0E1EBA9EA3693 if c >> 63 else c << 1) & (2**64 - 1)
        return c
    for b in (b'123456789', bytes(rng.randrange(256) for _ in range(300))):
        assert call('gn_crc64_bytes', buf(len(b), b), len(b), rt=C.c_uint64) == ref(b)


def semantics():
    m, o = buf(6160), buf(16)
    assert call('gl_init', m, 6160) == 1
    teach = lambda a, b: call('gl_teach', m, dw(3, 2, 40, a, b, a, 40, b, n=84), 84)
    parse = lambda *t: call('gl_parse', m, dw(3, 0, 0, 0, 0, *t, n=84), o, 84)
    assert teach(10, 11) == 1 and teach(12, 13) == 1
    assert parse(20, 40, 21) == 1 and get(o, 4) == (2, 40, 20, 21)
    assert parse(20, 41, 21) == 0


def truth():
    cat, w, rep = buf(1552), buf(98304), buf(32)
    h = dw(30, 20, 21, 31, 2, 50)
    assert call('gh_init', cat, 1552) == 1
    assert call('gh_put', cat, h, 100) == 1 and call('gh_put', cat, h, 100) == 2
    base = [20, 1, 2, 21, 2, 3, 20, 4, 5, 21, 5, 6]
    check = lambda f: call('gh_recheck', h, dw(*f), len(f) // 3, rep, w)
    assert check(base + [30, 1, 3, 30, 4, 6]) == 1 and get(rep, 3) == (2, 2, 0)
    assert check(base + [30, 1, 3, 31, 4, 6]) == 0 and get(rep, 3) == (2, 1, 1)
    assert call('gh_remove', cat, h) == 1 and call('gh_remove', cat, h) == 0


def checkpoint():
    a, b = buf(100, bytes(range(100))), buf(37, b'q' * 37)
    secs = buf(48, struct.pack('<IIQQIIQQ', 1, 0, A(a), 100, 3, 0, A(b), 37))
    n = C.c_uint64()
    assert call('gp_measure', secs, 2, C.byref(n)) == 1
    c, v = buf(n.value), buf(16)
    assert call('gp_pack', c, n.value, secs, 2) == 1 and call('gp_validate', c, n.value) == 1
    assert call('gp_section', c, n.value, 3, v) == 1
    p, ln = get(v, 2, 0, 'Q')
    assert C.string_at(p, ln) == b'q' * 37
    assert call('gp_section', c, n.value, 7, v) == 0
    dst, got = buf(64), C.c_uint64()
    assert call('gp_extract', c, n.value, 3, dst, 64, C.byref(got)) == 1 and dst.raw[:got.value] == b'q' * 37
    assert call('gp_extract', c, n.value, 3, dst, 8, C.byref(got)) == 0
    assert call('gp_pack', buf(n.value), n.value - 1, secs, 2) == 0
    assert call('gp_validate', c, n.value - 16) == 0
    bad = buf(n.value, c.raw[:n.value])
    C.memset(A(bad) + 90, 0xEE, 1)
    assert call('gp_validate', bad, n.value) == 0


def inquiry():
    st, scratch, rep = buf(4696), buf(4696), buf(32)
    progs = buf(192, prog(0, 1, 3) + prog(0, 1, 5) + prog(0, 1, 10))
    probes = buf(48, struct.pack('<6Q', 0, 0, 3, 5, 6, 2))
    assert call('gq_init', st, 3, 3, 4696) == 1 and call('gq_arith_fill', st, progs, probes, scratch) == 1
    q = call('gq_choose', st, rep)
    assert q in (1, 2) and get(rep, 4)[3] == 3
    out = C.c_uint64()
    assert call('gq_consensus', st, 1, C.byref(out)) == 0
    assert call('gq_observe', st, 1, 999) == 0
    assert call('gq_observe', st, 1, 15) == 1
    assert call('gq_consensus', st, 2, C.byref(out)) == 1 and out.value == 12
    assert call('gq_validate', st) == 1 and call('gq_arith_verify', st, progs, probes) == 1


def world():
    call('gw_reset')
    for _ in range(8): call('gw_observe', 0, 2, 1)
    for _ in range(6): call('gw_observe', 0, 5, 3)
    for _ in range(2): call('gw_observe', 0, 5, 0)
    r, o = solve(6, struct.pack('<3I', 1 << 3, 4, 1), 192)
    assert r == 1 and struct.unpack_from('<16i', o, 128)[0] == 5
    # V = 6/10 + 2/10 * V
    v = 0.0
    for _ in range(4): v = (6 + 2 * v) / 10
    assert abs(struct.unpack_from('<d', o)[0] - v) < 1e-9


def causal():
    def model(em, ev, dm, dv, qm):
        d = bytearray(8252)
        struct.pack_into('<9I', d, 0, 2, em, ev, dm, dv, qm, qm, 0, 1)
        struct.pack_into('<f', d, 60, 0.25)
        struct.pack_into('<2f', d, 60 + 1024, 0.2, 0.8)
        r, o = solve(7, bytes(d), 4)
        assert r == 1
        return struct.unpack('<f', o)[0]
    py = 0.25 * 0.8 + 0.75 * 0.2
    assert abs(model(0, 0, 0, 0, 2) - py) < 1e-5
    assert abs(model(2, 2, 0, 0, 1) - 0.25 * 0.8 / py) < 1e-5
    assert abs(model(0, 0, 1, 1, 2) - 0.8) < 1e-5


def counterfactual():
    d = bytearray(2140)
    struct.pack_into('<9I', d, 0, 2, 2, 2, 1, 0, 2, 2, 0, 1)
    struct.pack_into('<2f', d, 60, 0.5, 0.2)
    d[92:94] = b'\0\1'
    d[92 + 256:92 + 260] = b'\0\1\1\1'
    r, o = solve(8, bytes(d), 8)
    assert r == 1 and abs(struct.unpack('<d', o)[0] - 0.2 / (1 - 0.5 * 0.8)) < 1e-5


def mapping():
    m = buf(67592 + 128)
    assert call('gm_init', m, 2, 67592) == 1
    x = (C.c_float * 32)(1.0, 0.5)
    y = (C.c_float * 2)(0.8, 0.4)
    for _ in range(200):
        assert call('gm_train', m, x, y, 0.5, rt=C.c_float) >= 0
    data = m.raw[:67592] + bytes(x)
    r, o = solve(9, data, 8)
    assert r == 1 and all(abs(a - b) < 0.01 for a, b in zip(struct.unpack('<2f', o), (0.8, 0.4)))
    r, o = solve(10, data, 2)
    assert r == 1 and abs(o[0] - 204) <= 3 and abs(o[1] - 102) <= 3


def routing():
    t = buf(512)
    call('gu_routes_reset', t, 512)
    assert call('gu_choose', t, 3, 0xFF, 5) == -1
    for i in range(20):
        call('gu_feedback', t, 3, 1, int(i < 10))
        call('gu_feedback', t, 3, 6, int(i < 19))
    assert call('gu_choose', t, 3, 0xFF, 5) == 6 and call('gu_choose', t, 3, 0x02, 5) == -1


# ------------------------------------------------------------ executive stack
def depth():
    st, w = buf(12352), buf(20544)
    assert call('gd_init', st, 12352)
    ann, bob, cid, parent, grand, src = (call('gd_intern', st, s) for s in (b'ann', b'bob', b'cid', b'parent', b'grand', b'book'))
    assert call('gd_add_fact', st, dw(ann, parent, bob, 900, src, 0))
    assert call('gd_add_fact', st, dw(bob, parent, cid, 900, src, 0))
    q = dw(ann, grand, cid, 0, 1, 0)
    assert call('gd_reason', st, q, w) == 0
    assert call('gd_add_rule', st, dw(parent, parent, grand, 900))
    assert call('gd_reason', st, q, w) == 1
    assert call('gd_reason', st, dw(ann, grand, cid, 1, 1, 0), w) == 0


def language():
    st, w, s = buf(1581120), buf(8192), buf(16)
    assert call('glx_init', st, 1581120)
    a = call('glx_learn', st, b'The copper kettle boils water quickly.', 7, w)
    b = call('glx_learn', st, b'Glaciers carve deep valleys over centuries.', 9, w)
    assert a > 0 and b > 0
    assert call('glx_query', st, b'glaciers carve valleys', s, w) == 1
    r = get(w, 4, 16)
    assert r[0] == b and r[2] == 9
    assert call('glx_retract', st, b)
    assert call('glx_query', st, b'glaciers carve valleys', buf(16), w) == 0


def ngram():
    st, scratch, o = buf(2687040), buf(2687040), buf(4096)
    assert call('gng_init', st, 2687040)
    t = b'red green blue red green blue red green blue'
    assert call('gng_learn', st, t, len(t), scratch) == 1
    assert get(st, 2, 4)[0] == 3 and get(st, 1, 16, 'Q')[0] == 9
    seed = buf(16, b'red green')
    rq = buf(64, struct.pack('<8Q', A(st), A(seed), 9, A(o), 4096, 3, 1, 0))
    assert call('gng_generate', rq) == 3 and o.value == b'blue red green'


def executive():
    st, w, st2 = buf(4280576), buf(7000448), buf(4280576)

    def ask(s, q, mode=0, allow=7, tok=0):
        i, o = buf(len(q) + 1, q), buf(4096)
        r = call('gx_run', buf(72, struct.pack('<5Q4I2Q', A(s), A(w), A(i), A(o), 4096, allow, mode, tok, 0, 1, 0)))
        return r, o.value.decode()
    assert call('gx_init', st, 4280576) == 1
    for stmt in (b'otter eat clam', b'heron eat frog'):
        s, src = buf(32, stmt), buf(8, b'notes')
        assert call('gx_observe', st, buf(24, struct.pack('<QQII', A(s), A(src), 900, 0)), w) > 0
    docs = [buf(64, b'The lighthouse keeper trims the wick nightly.'), buf(64, b'Basalt columns form as lava cools.')]
    arr = buf(32, b''.join(struct.pack('<QII', A(d), i + 1, 0) for i, d in enumerate(docs)))
    assert call('gx_learn_batch', st, arr, 2, w) == 2
    r, a = ask(st, b'what does otter eat?')
    assert r == 1 and 'otter eat clam' in a and 'notes' in a
    assert ask(st, b'does otter eat frog?')[0] == 0
    r, a = ask(st, b'how do basalt columns form')
    assert r == 2 and 'lava cools' in a
    assert ask(st, b'calc 6 7 * 2 -') == (3, '40')
    assert ask(st, b'calc 1 0 /')[0] == -1 and ask(st, b'calc 1 2 +', allow=1)[0] == -3
    r, a = ask(st, b'The lighthouse', 3, tok=2)
    assert r == 4 and a.endswith('keeper trims')
    snap = buf(1593544)
    assert call('gx_export', st, snap, 1593544, w)
    assert call('gx_import', st2, snap, 1593544, w)
    assert ask(st2, b'what does heron eat?') == ask(st, b'what does heron eat?')
    assert call('gx_retract', st2, 2, w)
    assert ask(st2, b'how do basalt columns form')[0] == 0
    C.memset(A(snap) + 200, 0x7F, 1)
    assert not call('gx_import', st2, snap, 1593544, w)
    g = buf(32)
    assert call('gx_gray', buf(4, bytes([10, 20, 30, 200])), 2, 2, g)
    assert get(g, 2, 0, 'Q') == (4, 260) and get(g, 3, 16) == (10, 200, 65)


# ------------------------------------------------------------ frontier
def frontier1():
    a, w = buf(6208), buf(65600)
    assert call('G1Init', a, 77, 1, 1) == 1
    for f in ((1, 50, 2), (2, 51, 3)):
        assert call('G1PutFact', a, 77, dw(*f, 1, 800, 9, 0, 0)) == 1
    assert call('G1PutFact', a, 78, dw(1, 50, 2, 1, 800, 9, 0, 0)) == -1
    assert call('G1PutRule', a, 77, dw(50, 51, 52, 100, 0, 10, 0, 0)) == 1
    assert call('G1Infer', a, 77, w, 100000) == 0
    q = dw(1, 52, 3, n=36)
    assert call('G1Query', a, 77, w, q) == 1 and get(q, 1, 20)[0] == 700
    assert call('G1Query', a, 77, w, dw(3, 52, 1, n=36)) == 0


def frontier2():
    a, c, o = buf(20544), buf(32), buf(32)
    assert call('G2Init', a, 1) == 1 and call('G2Context', a, c) == 1
    for word, i, role in ((b'ada', 5, 1), (b'engine', 6, 1), (b'builds', 70, 2)):
        assert call('G2Bind', a, word, i, role) > 0
    assert call('G2Parse', a, c, b'ada builds engine', o) == 1 and get(o, 5) == (1, 5, 70, 6, 1)
    assert call('G2Parse', a, c, b'does it not builds engine', o) == 1 and get(o, 5) == (2, 5, 70, 6, 2)
    assert call('G2Parse', a, c, b'ada builds castle', o) == 0
    assert call('G2Bind', a, b'ada', 8, 1) > 0 and call('G2Lookup', a, b'ada', 1, buf(8)) == -2


def frontier3():
    a, o = buf(14400), buf(24)
    mem = lambda src, score, fl, t: buf(64, struct.pack('<8I4Q', 3, 1, 4, 60, 5, src, score, fl, t, 0, 0, 0))
    q = lambda t: buf(24, struct.pack('<4IQ', 1, 4, 60, 5, t))
    assert call('G3Init', a, 1) == 1
    assert call('G3Belief', a, q(50), o) == 0
    assert call('G3PutMemory', a, mem(100, 700, 0, 10)) > 0
    assert call('G3Belief', a, q(50), o) == 1 and get(o, 5) == (1, 700, 0, 1, 0)
    assert call('G3PutMemory', a, mem(101, 600, 1, 20)) > 0
    assert call('G3Belief', a, q(50), o) == 3 and get(o, 5) == (3, 700, 600, 1, 1)
    assert call('G3PutMemory', a, mem(100, 650, 1, 30)) > 0
    assert call('G3Belief', a, q(50), o) == 2


def frontier4():
    a = buf(9600)
    assert call('G4Init', a, 1, 1000, 1) == 1
    for act in ((11, 1, 0, 2, 0, 0, 5, 1), (12, 2, 0, 4, 0, 0, 5, 2), (13, 1, 0, 4, 0, 0, 40, 3)):
        assert call('G4Register', a, dw(*act)) > 0
    assert call('G4Goal', a, dw(500, 0x80, 0, 10)) > 0 and call('G4Goal', a, dw(501, 4, 0, 90)) > 0
    assert call('G4Select', a) == 501
    assert call('G4Plan', a, 100000) == 2 and get(a, 1, 88)[0] == 10


# ------------------------------------------------------------ side tables
def store():
    s = buf(128)
    tabs = [buf(128) for _ in range(4)]
    assert call('GenesisReasoningStoreInit', s, *tabs, 2, 2, 2, 2) == 0
    return s, tabs


def side_tables():
    s, tabs = store()
    recs = [bytes(rng.randrange(256) for _ in range(64)) for _ in range(4)]
    for k, r in enumerate(recs):
        assert call('GenesisReasoningStoreAppend', s, buf(64, r), k) == 0
    blob, n, o = buf(1024), C.c_uint32(), buf(64)
    blob = buf(1024, b'\xAA' * 1024)
    assert call('GenesisReasoningStoreSerialize', s, blob, 288, C.byref(n)) == 0 and blob.raw[:4] == b'GSR1'
    assert n.value == 288 and blob.raw[32:288] == b''.join(recs) and blob.raw[288:1024] == b'\xAA' * 736
    for t in tabs: C.memset(A(t), 0, 128)
    assert call('GenesisReasoningStoreReset', s) == 0 and get(s, 4, 48) == (0, 0, 0, 0)
    assert call('GenesisReasoningStoreDeserialize', s, blob, n.value) == 0
    for k, r in enumerate(recs):
        assert call('GenesisReasoningStoreGet', s, o, k, 0) == 0 and o.raw[:64] == r


def epistemic():
    s, tabs = store()
    rec = bytes(range(64))
    assert call('GenesisReasoningStoreAppend', s, buf(64, rec), 2) == 0
    path = os.path.join(work, 'epi.bin')
    blob = buf(1024)
    assert call('GenesisEpistemicSaveFile', s, C.c_wchar_p(path), blob, 1024) == 0
    img = open(path, 'rb').read()
    assert img[:4] == b'GEPI' and struct.unpack_from('<Q', img, 0x18)[0] == len(img) == 0x140 + 64
    assert img[0x140:] == rec
    s2, tabs2 = store()
    back = buf(1024)
    assert call('GenesisEpistemicReopenValidate', C.c_wchar_p(path), back, 1024) == 0
    assert call('GenesisEpistemicRestore', s2, back, len(img)) == 0 and tabs2[2].raw[:64] == rec
    assert call('GenesisEpistemicValidate', back, len(img) - 1) != 0
    assert img[0x30:0x50] == hashlib.sha256(rec).digest()
    assert img[0x50:0x70] == hashlib.sha256(img[:0x50] + bytes(32) + img[0x70:]).digest()
    for off in (0x10, 0x30, 0x50, 0x84, 0x140, len(img) - 1):
        bad = bytearray(img); bad[off] ^= 1
        assert call('GenesisEpistemicValidate', buf(len(bad), bytes(bad)), len(bad)) == 3, off
        assert call('GenesisEpistemicRestore', s2, buf(len(bad), bytes(bad)), len(bad)) == 3
    # A resealed container with an out-of-range section is still refused.
    bad = bytearray(img); struct.pack_into('<Q', bad, 0xE8, 1 << 40)
    bad[0x50:0x70] = bytes(32); bad[0x50:0x70] = hashlib.sha256(bad).digest()
    assert call('GenesisEpistemicValidate', buf(len(bad), bytes(bad)), len(bad)) == 3
    dirty = buf(1024, b'\xAA' * 1024); n = C.c_uint32()
    assert call('GenesisEpistemicBuild', s, dirty, 1024, C.byref(n)) == 0 and dirty.raw[:n.value] == img


# ------------------------------------------------------------ RAMF store
def sha256():
    o = buf(32)
    for n in (0, 3, 55, 56, 63, 64, 65, 1000):
        d = bytes(rng.randrange(256) for _ in range(n))
        call('gv_sha', buf(n, d), n, o)
        assert o.raw[:32] == hashlib.sha256(d).digest()


def ramf(name, versions=0, size=0, fresh=True):
    p = os.path.join(work, name)
    if fresh and os.path.exists(p): os.remove(p)
    err = C.c_int()
    h = call('RAMF_Open', C.c_wchar_p(p), versions, size, C.byref(err), rt=C.c_uint64)
    assert h and not err.value, err.value
    return h


def rget(h, key, ver=0):
    o, n = buf(4096), C.c_uint32()
    r = call('RAMF_Read', h, ver, key, o, 4096, C.byref(n))
    return o.raw[:n.value] if r == 0 else None


def rput(h, key, val):
    return call('RAMF_Write', h, key, val, len(val))


def ramf_versions():
    h = ramf('v.ramf', 4)
    v = C.c_uint64()
    assert rput(h, b'k', b'one') == 0 and rput(h, b'k', b'two') == 0
    assert call('RAMF_Begin', h) == 0 and rput(h, b'k', b'x') == 0 and rget(h, b'k') == b'x'
    assert call('RAMF_Abort', h) == 0 and rget(h, b'k') == b'two'
    assert call('RAMF_Begin', h) == 0 and rput(h, b'a', b'1') == 0 and rput(h, b'b', b'2') == 0
    assert call('RAMF_Commit', h, C.byref(v)) == 0 and v.value == 3
    assert call('RAMF_Rollback', h, 1, C.byref(v)) == 0 and v.value == 4
    assert rget(h, b'k') == b'one' and rget(h, b'a') is None and rget(h, b'k', 2) == b'two'
    assert rput(h, b'k', b'five') == 0 and rget(h, b'k', 1) is None and rget(h, b'k', 2) == b'two'
    assert call('RAMF_Rollback', h, 1, C.byref(v)) == 9
    call('RAMF_Close', h)
    h = ramf('v.ramf', fresh=False)
    assert call('RAMF_Head', h, rt=C.c_uint64) == 5 and rget(h, b'k') == b'five'
    call('RAMF_Close', h)
    h = ramf('cap.ramf', 100, 1000)
    for i in range(20): assert rput(h, b'k', b'z' * 300) == 0
    assert rget(h, b'k', 17) is None and rget(h, b'k', 18) == b'z' * 300
    assert rput(h, b'k', b'z' * 2000) == 7
    call('RAMF_Close', h)


def ramf_experts():
    h = ramf('e.ramf')
    ex = lambda i, caps, kind, name: buf(80, struct.pack('<3Q2I2Q32s', i, 1, caps, kind, 0, 7, 100, name))
    assert call('RAMF_ExpertRegister', h, ex(1, 0b101, 0, b'net')) == 0
    assert call('RAMF_ExpertRegister', h, ex(2, 0b001, 1, b'mind')) == 0
    assert call('RAMF_ExpertRegister', h, ex(3, 0, 1, b'none')) == 1 and call('RAMF_ExpertRegister', h, ex(3, 1, 9, b'x')) == 1
    call('RAMF_Close', h)
    h = ramf('e.ramf', fresh=False)
    o, n = buf(800), C.c_uint32()
    find = lambda c: (call('RAMF_ExpertLookup', h, c, o, 10, C.byref(n)), [get(o, 1, i * 80, 'Q')[0] for i in range(n.value)])[1]
    assert find(0b100) == [1] and find(1) == [1, 2] and find(0b10) == []
    assert call('RAMF_ExpertRemove', h, 1) == 0 and find(1) == [2] and call('RAMF_ExpertRemove', h, 1) == 9
    call('RAMF_Close', h)


def ramf_threads():
    call('RAMF_Close', ramf('t.ramf', 256))
    errors, seen = [], []

    def worker(i):
        h = ramf('t.ramf', fresh=False)
        v = C.c_uint64()
        for j in range(15):
            if call('RAMF_Increment', h, b'count', C.byref(v)): errors.append('incr')
            seen.append(v.value)
            body = bytes([i, j]) * 200
            if call('RAMF_Begin', h) or rput(h, b'a', body) or rput(h, b'b', body) or call('RAMF_Commit', h, 0): errors.append('tx')
            ver = call('RAMF_Head', h, rt=C.c_uint64)
            a, b = rget(h, b'a', ver), rget(h, b'b', ver)
            if a is None or a != b: errors.append('torn')
        call('RAMF_Close', h)
    ts = [threading.Thread(target=worker, args=(i,)) for i in range(8)]
    for t in ts: t.start()
    for t in ts: t.join()
    h = ramf('t.ramf', fresh=False)
    assert not errors, errors[:5]
    assert sorted(seen) == list(range(1, 121)) and rget(h, b'count') == b'120'
    assert call('RAMF_Head', h, rt=C.c_uint64) == 240 and rget(h, b'a') == rget(h, b'b')
    call('RAMF_Close', h)


def ramf_recovery():
    p = os.path.join(work, 'r.ramf')
    for x in (p, p + '.bak', p + '.corrupt'):
        if os.path.exists(x): os.remove(x)
    v = C.c_uint64()
    recover = lambda: call('RAMF_Recover', C.c_wchar_p(p), C.byref(v))
    h = ramf('r.ramf')
    assert call('RAMF_Backup', h) == 9 and recover() == 9
    assert rput(h, b'k', b'one') == 0 and call('RAMF_Backup', h) == 0 and rput(h, b'k', b'two') == 0
    assert recover() == 1
    call('RAMF_Close', h)
    with open(p, 'r+b') as f: f.write(b'XXXX')
    err = C.c_int()
    assert not call('RAMF_Open', C.c_wchar_p(p), 0, 0, C.byref(err), rt=C.c_uint64) and err.value == 8
    assert recover() == 0 and v.value == 2 and os.path.exists(p + '.corrupt')
    h = ramf('r.ramf', fresh=False)
    assert rget(h, b'k') == b'two' and rget(h, b'k', 1) == b'one'
    call('RAMF_Close', h)


cases = [expressions, synthesis, skills, abstraction, neural, crc64, semantics, truth, checkpoint, inquiry, world,
         causal, counterfactual, mapping, routing, depth, language, ngram, executive, frontier1, frontier2,
         frontier3, frontier4, side_tables, epistemic, sha256, ramf_versions, ramf_experts, ramf_threads, ramf_recovery]
failed = 0
for c in cases:
    try:
        c()
        print('[PASS]', c.__name__, flush=True)
    except Exception:
        failed += 1
        print('[FAIL]', c.__name__, traceback.format_exc().strip().splitlines()[-3:], flush=True)
print(f'engines passed={len(cases) - failed}/{len(cases)}')
sys.exit(1 if failed else 0)
