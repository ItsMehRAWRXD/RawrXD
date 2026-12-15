#!/usr/bin/env python3
"""Declared-vs-defined audit (header declarations against definitions).

Runs universal-ctags over the tracked C/C++ sources under src/ include/ kernels/
asm/ 3rdparty/ and collects every function *prototype* declared in an audited
header (member or free).  A prototype counts as defined when a function body
with the same (innermost class scope, name, parameter count) exists anywhere in
the scanned tree, or (for free/extern "C" prototypes) a MASM `name PROC` exists
in a tracked .asm file.  Pure virtual, `= default`, `= delete` prototypes are
excluded.  Result rows:
  DEFINED                    exact match
  DEFINED_OTHER_ARITY        name+scope defined, but no definition with this
                             parameter count (overload/default-arg review)
  UNDEFINED_REFERENCED       no definition anywhere; name is used at call sites
  UNDEFINED_UNREFERENCED     no definition anywhere; no call site beyond the
                             declaration(s) (dead declaration)
UTF-16 (BOM) sources are decoded to UTF-8 in a staging tree before ctags runs
(ctags cannot parse UTF-16; skipping them produced false UNDEFINED rows), and
out-of-class `Scope::Name(...) = default;` definitions are counted as defined.
Usage: declared_defined_audit.py <repo> <out.tsv> <regex-of-audited-headers>...
"""
import json, os, re, subprocess, sys, collections, tempfile

repo, out = sys.argv[1], sys.argv[2]
pats = [re.compile(p) for p in sys.argv[3:]]
files = subprocess.check_output(['git', '-C', repo, 'ls-files', 'src', 'include', 'kernels', 'asm', '3rdparty'], text=True).split('\n')
csrc = [f for f in files if re.search(r'\.(c|cc|cpp|cxx|h|hh|hpp|hxx|inl|ipp)$', f)]
asms = [f for f in files if f.lower().endswith('.asm')]
def read_text(path):
    b = open(path, 'rb').read()
    if b[:2] in (b'\xff\xfe', b'\xfe\xff'):
        return b.decode('utf-16', errors='replace'), True
    return b.decode('utf-8', errors='replace'), False

stage = tempfile.mkdtemp(prefix='dda_stage_')
texts = {}
utf16 = 0
for f in csrc:
    src = os.path.join(repo, f)
    if not os.path.isfile(src): continue
    txt, was16 = read_text(src)
    texts[f] = txt
    dst = os.path.join(stage, f)
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    if was16:
        utf16 += 1
        open(dst, 'w', encoding='utf-8').write(txt)
    else:
        os.symlink(os.path.abspath(src), dst)
lst = os.path.join(stage, '.dda_files.txt')
open(lst, 'w').write('\n'.join(f for f in csrc if f in texts) + '\n')
tags = subprocess.run(['ctags', '--output-format=json', '--kinds-c++=+p', '--kinds-c=+p', '--fields=+nSKZE',
                       '--fields-c++=+{properties}', '--langmap=c++:+.h.inl.ipp.hh.hxx', '-L', lst, '-f', '-'],
                      cwd=stage, capture_output=True, text=True).stdout.splitlines()

def arity(sig):
    s = (sig or '()').strip()
    if not s.startswith('('): return -1
    depth = 0; body = ''
    for ch in s[1:]:
        if ch in '(<[{': depth += 1
        elif ch in ')>]}':
            if depth == 0: break
            depth -= 1
        body += ch
    b = body.strip()
    if b in ('', 'void'): return 0
    n = 1; d = 0
    for ch in b:
        if ch in '(<[{': d += 1
        elif ch in ')>]}': d -= 1
        elif ch == ',' and d == 0: n += 1
    return n

def inner(scope):
    return (scope or '').split('::')[-1]

defs = collections.defaultdict(set)   # (inner scope, name) -> set(arity)
protos = []
for line in tags:
    try: t = json.loads(line)
    except Exception: continue
    k = t.get('kind')
    if k == 'function':
        defs[(inner(t.get('scope')), t['name'])].add(arity(t.get('signature')))
        defs[('', t['name'])].add(arity(t.get('signature')))  # free/any-scope index
    elif k == 'prototype':
        props = t.get('properties', '')
        if any(p in props.split(',') for p in ('pure', 'default', 'delete')): continue
        if not any(p.search(t['path']) for p in pats): continue
        if not re.search(r'\.(h|hh|hpp|hxx|inl|ipp)$', t['path']): continue
        protos.append(t)
for f, txt in texts.items():
    for m in re.finditer(r'\b(\w+)::(~?\w+)\s*\([^;{)]*\)\s*(?:noexcept\s*)?=\s*default\s*;', txt):
        defs[(m.group(1), m.group(2))].add(-1)
asm_procs = set()
for f in asms:
    try: txt = open(os.path.join(repo, f), errors='replace').read()
    except Exception: continue
    for m in re.finditer(r'^\s*([A-Za-z_@$?][\w@$?]*)\s+PROC\b', txt, re.M | re.I):
        asm_procs.add(m.group(1))
# call-site index: occurrences of `name(` across scanned C/C++ sources minus
# the number of prototype/definition tags of that name (approximate use count)
callcnt = collections.Counter(); tagcnt = collections.Counter()
for f, txt in texts.items():
    for m in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', txt): callcnt[m.group(1)] += 1
for line in tags:
    try: t = json.loads(line)
    except Exception: continue
    if t.get('kind') in ('function', 'prototype'): tagcnt[t['name']] += 1
rows = []; cnt = collections.Counter()
seen = set()
for t in protos:
    sc = inner(t.get('scope')); n = t['name']; a = arity(t.get('signature'))
    key = (t['path'], sc, n, t.get('signature', ''))
    if key in seen: continue
    seen.add(key)
    got = defs.get((sc, n), set())
    if not sc and n in asm_procs: st = 'DEFINED'
    elif a in got or (-1 in got): st = 'DEFINED'
    elif got: st = 'DEFINED_OTHER_ARITY'
    elif sc == n or sc == n.lstrip('~'):  # ctor/dtor
        st = 'DEFINED' if (sc, n) in defs else 'UNDEFINED'
    else: st = 'UNDEFINED'
    if st == 'UNDEFINED':
        st = 'UNDEFINED_REFERENCED' if callcnt[n] > tagcnt[n] else 'UNDEFINED_UNREFERENCED'
    cnt[st] += 1
    rows.append((st, t['path'], str(t.get('line', '')), t.get('scope', ''), n, t.get('signature', '').replace('\t', ' ')))
rows.sort(key=lambda r: (not r[0].startswith('UNDEFINED'), r[0], r[1], int(r[2] or 0)))
with open(out, 'w') as o:
    o.write('status\theader\tline\tscope\tname\tsignature\n')
    for r in rows: o.write('\t'.join(r) + '\n')
print(dict(cnt), 'prototypes=', len(rows), 'utf16_decoded=', utf16)
