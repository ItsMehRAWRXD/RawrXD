import re, pathlib, subprocess
p=pathlib.Path(__file__).resolve().parent
s=(p/'hexmag_moe.asm').read_text()
lines=['.intel_syntax noprefix','.text']
for line in s.splitlines():
    line=line.split(';')[0].strip()
    if not line or line in ('.code','END') or line.endswith(' ENDP'): continue
    if line.startswith('PUBLIC '): line='.globl '+line.split()[1]
    elif line.endswith(' PROC'): line=line.split()[0]+':'
    line=re.sub(r'\b([0-9][0-9a-fA-F]*)h\b',r'0x\1',line)
    lines.append(line)
(p/'hexmag_linux.s').write_text('\n'.join(lines)+'\n.section .note.GNU-stack,"",@progbits\n')
subprocess.run(['cc','-O2',str(p/'test.c'),str(p/'hexmag_linux.s'),'-lm','-o',str(p/'test')],check=True)
subprocess.run([str(p/'test')],check=True)
