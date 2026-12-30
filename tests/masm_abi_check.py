"""Static x64 ABI check for MASM sources.

usage: masm_abi_check.py <file-or-glob>...

Public procedures must preserve nonvolatile registers. Every call to a Win32
import or a public procedure must have a 16-byte aligned stack and 32 bytes of
shadow space. Private helpers may use their own register conventions, but any
nonvolatile register they change must be preserved by their public callers.
"""
import glob, os, re, sys

NV = ['rbx', 'rsi', 'rdi', 'rbp', 'r12', 'r13', 'r14', 'r15']
ALIAS = {r: r for r in NV}
for r in ('r12', 'r13', 'r14', 'r15'):
    for s in 'dwb':
        ALIAS[r + s] = r
for r, names in {'rbx': 'ebx bx bl bh', 'rsi': 'esi si sil', 'rdi': 'edi di dil', 'rbp': 'ebp bp bpl'}.items():
    for n in names.split():
        ALIAS[n] = r
WRITE = re.compile(r'^(mov|movzx|movsx|movsxd|lea|xor|add|sub|and|or|inc|dec|shl|shr|sar|imul|neg|not|pop|xchg|'
                   r'cmov\w*|set\w*|rol|ror|bswap|adc|sbb)\s+(\w+)', re.I)


def value(expr, equs):
    e = expr.strip().lower()
    e = re.sub(r'\b([0-9][0-9a-f]*)h\b', lambda m: str(int(m.group(1), 16)), e)
    e = re.sub(r'\b([a-z_]\w*)\b', lambda m: str(equs[m.group(1)]) if m.group(1) in equs else m.group(0), e)
    if not re.fullmatch(r'[0-9+\-*/() ]+', e):
        return None
    return int(eval(e))


def load(path, seen):
    path = os.path.abspath(path)
    if path in seen or not os.path.exists(path):
        return []
    seen.add(path)
    out = []
    for i, raw in enumerate(open(path, encoding='utf-8', errors='replace').read().splitlines(), 1):
        line = raw.split(';')[0].strip()
        if not line:
            continue
        m = re.match(r'^include\s+(\S+)', line, re.I)
        if m:
            for base in (os.path.dirname(path), os.path.join(ROOT, 'src', 'asm', 'genesis')):
                inc = os.path.join(base, m.group(1).strip('<>"'))
                if os.path.exists(inc):
                    out += load(inc, seen)
                    break
            continue
        out.append((path, i, line))
    return out


def expand(lines, macros, depth=0):
    out = []
    for src, no, line in lines:
        parts = line.split(None, 1)
        name = parts[0].lower()
        if name in macros and depth < 8:
            params, body = macros[name]
            args = [a.strip() for a in parts[1].split(',')] if len(parts) > 1 else []
            sub = dict(zip(params, args + [''] * len(params)))
            inst = []
            for b in body:
                for p, a in sub.items():
                    b = re.sub(r'(?<![\w])' + re.escape(p) + r'(?![\w])', lambda _: a, b)
                inst.append((src, no, b.replace('&', '')))
            out += expand(inst, macros, depth + 1)
        else:
            out.append((src, no, line))
    return out


def parse(path):
    lines = load(path, set())
    macros, rest, cur = {}, [], None
    for item in lines:
        line = item[2]
        m = re.match(r'^(\w+)\s+MACRO\b\s*(.*)$', line, re.I)
        if m and cur is None:
            cur = m.group(1).lower()
            params = [p.split(':')[0].strip() for p in m.group(2).split(',') if p.strip()]
            macros[cur] = (params, [])
            continue
        if cur is not None:
            if re.match(r'^ENDM\b', line, re.I):
                cur = None
            else:
                macros[cur][1].append(line)
            continue
        rest.append(item)
    rest = expand(rest, macros)
    equs, public, extern, procs = {}, set(), set(), {}
    proc = None
    for src, no, line in rest:
        m = re.match(r'^(\w+)\s+EQU\s+(.+)$', line, re.I)
        if m:
            v = value(m.group(2), equs)
            if v is not None:
                equs[m.group(1).lower()] = v
            continue
        m = re.match(r'^PUBLIC\s+(.+)$', line, re.I)
        if m:
            public |= {s.strip() for s in m.group(1).split(',')}
            continue
        m = re.match(r'^(?:EXTERN|EXTRN|EXTERNDEF)\s+(.+)$', line, re.I)
        if m:
            extern |= {s.split(':')[0].strip() for s in m.group(1).split(',')}
            continue
        m = re.match(r'^(\w+)\s+PROC\b', line, re.I)
        if m:
            proc = m.group(1)
            procs[proc] = {'file': os.path.relpath(src, ROOT), 'line': no, 'body': []}
            continue
        if proc and re.match(r'^\w+\s+ENDP\b', line, re.I):
            proc = None
            continue
        if proc:
            procs[proc]['body'].append(line)
    return equs, public, extern, procs


def analyze(p, equs):
    body = p['body']
    pushed, frame, aligned_base = [], 0, 8
    # Argument guards may run before the prologue. Skip them only when they
    # leave the stack and nonvolatile registers alone and make no calls.
    start = 0
    for i, b in enumerate(body):
        lo = b.lower()
        if lo.startswith('push') or re.match(r'^sub\s+rsp', lo):
            start = i
            break
        m = WRITE.match(b)
        if 'rsp' in lo or lo.startswith('call') or (m and m.group(2).lower() in ALIAS):
            break
    for b in body[start:]:
        lo = b.lower()
        if lo.startswith('.') or re.match(r'^mov\s+rbp\s*,\s*rsp$', lo):
            continue
        m = re.match(r'^push\s+(\w+)$', lo)
        if m:
            pushed.append(m.group(1))
            continue
        if re.match(r'^and\s+rsp\s*,\s*-16$', lo):
            aligned_base = 0
            continue
        m = re.match(r'^sub\s+rsp\s*,\s*(.+)$', lo)
        if m:
            v = value(m.group(1), equs)
            if v is None:
                p['unknown_frame'] = m.group(1)
                v = 0
            frame += v
            continue
        break
    used, calls = set(), []
    for b in body:
        lo = b.lower()
        m = WRITE.match(b)
        if m and m.group(2).lower() in ALIAS and m.group(1).lower() != 'pop':
            used.add(ALIAS[m.group(2).lower()])
        if re.match(r'^(rep\w*\s+)?(movs[bwdq]|cmps[bwdq])\b', lo):
            used |= {'rsi', 'rdi'}
        if re.match(r'^(rep\w*\s+)?(stos[bwdq]|scas[bwdq])\b', lo):
            used.add('rdi')
        if re.match(r'^(rep\w*\s+)?lods[bwdq]\b', lo):
            used.add('rsi')
        m = re.match(r'^call\s+(\S+)', b, re.I)
        if m:
            calls.append(m.group(1))
        m = re.match(r'^jmp\s+(\w+)$', b, re.I)
        if m:
            p.setdefault('jumps', []).append(m.group(1))
    p.update(pushed=set(pushed), frame=frame, used=used, calls=calls,
             aligned=(aligned_base + 8 * len(pushed) + frame) % 16 == 0)


ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main(patterns):
    files = sorted({f for g in patterns for f in glob.glob(os.path.join(ROOT, g))})
    failures, checked, public_count = [], 0, 0
    for f in files:
        equs, public, extern, procs = parse(f)
        for p in procs.values():
            analyze(p, equs)

        def clobbers(name, seen):
            p = procs[name]
            out = set(p['used'])
            for c in p['calls'] + p.get('jumps', []):
                if c in procs and c not in public and c not in seen:
                    out |= clobbers(c, seen | {c})
            return out - p['pushed']

        for name, p in procs.items():
            checked += 1
            issues = []
            if 'unknown_frame' in p:
                issues.append('unresolved frame size ' + p['unknown_frame'])
            is_public = name in public
            if is_public:
                public_count += 1
                if name != 'mainCRTStartup':
                    bad = sorted(clobbers(name, {name}))
                    if bad:
                        issues.append('clobbers ' + ','.join(bad))
            abi_calls = [c for c in p['calls'] if c in extern or c in public or c not in procs]
            if abi_calls:
                if not p['aligned']:
                    issues.append(f'stack misaligned at call {abi_calls[0]}')
                if p['frame'] < 0x20:
                    issues.append(f'no shadow space at call {abi_calls[0]}')
            if issues:
                failures.append(f'{p["file"]}:{p["line"]} {name}: ' + '; '.join(issues))
    for x in failures:
        print('[FAIL]', x)
    print(f'files={len(files)} procedures={checked} public={public_count} failures={len(failures)}')
    return 1 if failures or not files else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
