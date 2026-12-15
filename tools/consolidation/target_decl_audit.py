#!/usr/bin/env python3
"""Target-level declared-vs-defined audit for RawrXD-Win32IDE-Native (+ linked libs).

Inputs
  --dda  TSV(s) from declared_defined_audit.py (source-level, whole tree)
  --deps dir of gcc -M dependency files for every unit linked into the target
  --syms file with demangled defined symbols (nm -C --defined-only of all objects)
  --repo repo root (to scan .asm for MASM-defined C symbols)
Every prototype declared in a header that the target actually includes is
classified as
  DEFINED_SOURCE         source-level audit found a body (any TU)
  DEFINED_OBJECT         a linked object defines scope::name
  DEFINED_MASM           C symbol defined in a tracked .asm (PROC / PUBLIC / macro arg)
  STATIC_ASSERT_FP       ctags artefact (offsetof inside static_assert)
  DECLARED_NOT_DEFINED   no body anywhere; no linked object defines it.  Because
                         the target links with zero unresolved project symbols,
                         every such declaration is uncalled in the target.
"""
import argparse, collections, csv, glob, os, re, subprocess
ap = argparse.ArgumentParser()
ap.add_argument('--dda', nargs='+', required=True)
ap.add_argument('--deps', required=True)
ap.add_argument('--syms', required=True)
ap.add_argument('--repo', required=True)
ap.add_argument('--out', required=True)
a = ap.parse_args()
hs = set()
for d in glob.glob(os.path.join(a.deps, '*.d')):
    for tok in open(d).read().replace('\\\n', ' ').split():
        if tok.endswith(':'): continue
        p = os.path.normpath(tok)
        if re.match(r'^(src|include)/.*\.(h|hpp|hxx|inl)$', p): hs.add(p)
idx = set()
for s in open(a.syms).read().split('\n'):
    base = re.sub(r'\[abi:[^\]]*\]', '', s.split('(')[0]).strip()
    parts = base.split('::')
    if len(parts) >= 2: idx.add((parts[-2], parts[-1]))
    idx.add(('', parts[-1]))
asm = set()
files = subprocess.check_output(['git', '-C', a.repo, 'ls-files', 'src'], text=True).split('\n')
for f in files:
    if not f.lower().endswith('.asm'): continue
    try: t = open(os.path.join(a.repo, f), errors='replace').read()
    except Exception: continue
    for m in re.finditer(r'^\s*(?:[A-Z_][A-Z0-9_]*\s+)?([A-Za-z_]\w*)\s*(?:,|\s+PROC\b)', t, re.M): asm.add(m.group(1))
    for m in re.finditer(r'^\s*PUBLIC\s+([A-Za-z_]\w*)', t, re.M | re.I): asm.add(m.group(1))
seen = set(); rows = []; cnt = collections.Counter()
for path in a.dda:
    for r in csv.reader(open(path), delimiter='\t'):
        if r[0] == 'status' or r[1] not in hs: continue
        k = tuple(r[1:])
        if k in seen: continue
        seen.add(k)
        sc = r[3].split('::')[-1] if r[3] else ''; n = r[4]
        if r[0].startswith('DEFINED'): st = 'DEFINED_SOURCE'
        elif n == 'offsetof': st = 'STATIC_ASSERT_FP'
        elif (sc, n) in idx or (not sc and ('', n) in idx): st = 'DEFINED_OBJECT'
        elif not sc and n in asm: st = 'DEFINED_MASM'
        else: st = 'DECLARED_NOT_DEFINED'
        cnt[st] += 1
        rows.append([st] + r[1:])
rows.sort(key=lambda r: (r[0] != 'DECLARED_NOT_DEFINED', r[0], r[1], int(r[2] or 0)))
with open(a.out, 'w') as o:
    o.write('status\theader\tline\tscope\tname\tsignature\n')
    for r in rows: o.write('\t'.join(r) + '\n')
print('target_headers=', len(hs), dict(cnt))
print(collections.Counter(r[1] for r in rows if r[0] == 'DECLARED_NOT_DEFINED').most_common())
