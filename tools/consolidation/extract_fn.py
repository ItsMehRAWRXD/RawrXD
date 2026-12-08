#!/usr/bin/env python3
"""extract_fn.py <commit> <path> <Qualified::name> : print the full definition(s)
of a function from a historical blob (brace matching aware of strings/comments)."""
import subprocess, sys, re
c, p, q = sys.argv[1:4]
b = subprocess.run(['git', 'show', f'{c}:{p}'], capture_output=True).stdout
t = b.decode('utf-16') if b[:2] in (b'\xff\xfe', b'\xfe\xff') else b.decode('utf-8', 'replace')
t = t.lstrip('\ufeff').replace('\r\n', '\n')
pat = re.compile(r'^[^\n;{}#/]*\b' + re.escape(q) + r'\s*\(', re.M)
out = []
for m in pat.finditer(t):
    i = m.start(); j = m.end(); depth = 0; k = j; n = len(t); started = False
    # find opening brace of body (skip if a ';' appears first => declaration)
    while k < n:
        ch = t[k]
        if ch == ';' and not started and depth == 0: break
        if ch == '(' : depth += 1
        elif ch == ')': depth -= 1
        elif ch == '{' and depth <= 0: started = True; break
        k += 1
    if not started: continue
    d = 0; s = k; mode = None
    while s < n:
        ch = t[s]; nx = t[s+1] if s+1 < n else ''
        if mode == 'line':
            if ch == '\n': mode = None
        elif mode == 'block':
            if ch == '*' and nx == '/': mode = None; s += 1
        elif mode in ('"', "'"):
            if ch == '\\': s += 1
            elif ch == mode: mode = None
        elif mode == 'raw':
            if t.startswith(rawend, s): s += len(rawend) - 1; mode = None
        else:
            if ch == '/' and nx == '/': mode = 'line'
            elif ch == '/' and nx == '*': mode = 'block'
            elif ch == 'R' and nx == '"' and (s == 0 or not (t[s-1].isalnum() or t[s-1] == '_')):
                e = t.index('(', s); rawend = ')' + t[s+2:e] + '"'; mode = 'raw'; s = e
            elif ch in '"\'': mode = ch
            elif ch == '{': d += 1
            elif ch == '}':
                d -= 1
                if d == 0: break
        s += 1
    out.append(t[i:s+1])
sys.stdout.write('\n\n'.join(out) + ('\n' if out else ''))
sys.exit(0 if out else 1)
