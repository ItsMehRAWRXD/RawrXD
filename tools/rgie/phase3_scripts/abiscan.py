import re,sys,glob
NV=['rbx','rbp','rsi','rdi','r12','r13','r14','r15']
alias={'rbx':['rbx','ebx','bx','bl','bh'],'rbp':['rbp','ebp','bp','bpl'],'rsi':['rsi','esi','si','sil'],'rdi':['rdi','edi','di','dil']}
for r in ['r12','r13','r14','r15']: alias[r]=[r,r+'d',r+'w',r+'b']
DST=re.compile(r'^\s*(?:[A-Za-z_@][\w@]*::?\s*)?(mov|movzx|movsx|movsxd|lea|xor|add|sub|inc|dec|and|or|shl|shr|sar|imul|neg|not|pop|xchg|cmov\w+|set\w+|bsf|bsr|popcnt|rol|ror|adc|sbb)\s+([a-z0-9]+)\b',re.I)
for f in sys.argv[1:]:
    txt=open(f,errors='replace').read().splitlines()
    cur=None
    for i,l in enumerate(txt):
        s=l.split(';')[0]
        m=re.match(r'^\s*([A-Za-z_][\w]*)\s+PROC\b',s,re.I)
        if m: cur={'name':m.group(1),'push':set(),'w':{},'xmm':set(),'line':i+1}; continue
        if cur is None: continue
        if re.match(r'^\s*\w+\s+ENDP\b',s,re.I):
            bad=[r for r in cur['w'] if r not in cur['push']]
            xb=sorted(x for x in cur['xmm'] if int(x[3:])>=6)
            if bad or xb: print(f"{f}:{cur['line']} {cur['name']}: clobbers non-volatile {bad} (first write line {[cur['w'][r] for r in bad]}) xmm6-15 written={xb}")
            cur=None; continue
        pm=re.match(r'^\s*push\s+([a-z0-9]+)',s,re.I)
        if pm: cur['push'].add(pm.group(1).lower()); continue
        if re.search(r'\brep\s+stos|\bstos[bwdq]\b',s,re.I): cur['w'].setdefault('rdi',i+1)
        if re.search(r'\brep\s+movs|\bmovs[bwq]\b|\bmovsd\s*$',s,re.I): cur['w'].setdefault('rdi',i+1); cur['w'].setdefault('rsi',i+1)
        dm=DST.match(s)
        if dm and dm.group(1).lower()!='pop':
            d=dm.group(2).lower()
            for r,al in alias.items():
                if d in al: cur['w'].setdefault(r,i+1)
        for x in re.findall(r'\b[xy]mm(\d+)\b',s,re.I):
            # crude: first operand written
            fm=re.match(r'^\s*v?\w+\s+[xy]mm(\d+)',s,re.I)
            if fm: cur['xmm'].add('xmm'+fm.group(1))
