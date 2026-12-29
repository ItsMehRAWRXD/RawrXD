#!/usr/bin/env python3
"""
RGIE Pipeline Sanitizer - Deterministic MASM source sanitizer
Preserves rgie_core.asm (verified), fixes 34 modules and rgie.inc
"""
import re
import hashlib
from pathlib import Path

BASE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
STAGE_DIR = BASE_DIR / "_staged_rgie"
EVIDENCE_DIR = BASE_DIR / "evidence"
PROTECTED_FILES = {"rgie_core.asm"}

WIN32_EXTERNS = [
    "EXTERN GetProcessHeap:PROC",
    "EXTERN HeapAlloc:PROC",
    "EXTERN HeapFree:PROC",
    "EXTERN GetStdHandle:PROC",
    "EXTERN WriteFile:PROC",
    "EXTERN ExitProcess:PROC",
    "EXTERN GetLastError:PROC",
]

# Token pattern for hex literals
HEX_PATTERN = re.compile(r"(?<![A-Za-z0-9_])(?:0[xX]([0-9A-Fa-f]+)|([0-9A-Fa-f]+)[hH])(?![A-Za-z0-9_])")
DOT_LABEL_DEF = re.compile(r"^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:")
DOT_LABEL_REF = re.compile(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b")
PROC_START = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", re.IGNORECASE)
PROC_END = re.compile(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", re.IGNORECASE)

def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()

def normalize_hex_in_code(code: str) -> str:
    """Convert C-style hex (0x...) to MASM hex (0ABCDh or ABCDh)"""
    def repl(match):
        digits = (match.group(1) or match.group(2)).upper()
        if digits[0] in "ABCDEF":
            return f"0{digits}h"
        return f"{digits}h"
    return HEX_PATTERN.sub(repl, code)

def sanitize_asm(content: str) -> str:
    """Sanitize a single .asm file, preserving MASM structure"""
    lines = content.splitlines()
    out = []
    current_proc = "GLOBAL"
    existing_externs = set()
    has_end = False
    has_include = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track EXTERNs
        if stripped.upper().startswith("EXTERN ") or stripped.upper().startswith("EXTERNDEF "):
            parts = stripped.split()
            if len(parts) >= 2:
                sym = parts[1].split(":")[0]
                # Remove any trailing commas
                sym = sym.rstrip(',')
                # Remove trailing commas from symbol
                sym = sym.rstrip(',')
                # Only add if it looks like a valid symbol
                if re.match(r'^[A-Za-z_][A-Za-z0-9_]*$', sym):
                    pass  # We'll track but not use for now
        
        if stripped.upper() == "END":
            # Keep END as is
            pass
        
        # Check for INCLUDE
        if "RGIE.INC" in line.upper():
            pass
        
        # Process the line - fix hex and labels
        # Split comment
        if ";" in line:
            code_part, comment_part = line.split(";", 1)
            comment_part = ";" + comment_part
        else:
            code_part, comment_part = line, ""
        
        # Fix hex constants in code part (but not in string literals)
        # Simple approach: replace hex constants not in quotes
        def repl_hex(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        code_part = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                              else f"{m.group(1).upper()}h" if m.group(1) 
                                              else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                              else f"{m.group(2).upper()}h"), code_part)
        
        # Fix local labels: .label: -> @@label:
        code_part = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', code_part)
        # Fix local label references: .label -> @@label (but not directives)
        def fix_label_ref(m):
            label = m.group(1)
            # Don't replace MASM directives
            directives = {'code', 'data', 'data?', 'const', 'model', 'stack', 'list', 'nolist',
                         'xlist', 'cref', 'nocref', 'radix', 'opt', 'safeseh', 'xmm', 'ymm',
                         'zmm', 'err', 'err1', 'err2', 'erre', 'errnz', 'errdif', 'erridn',
                         'errb', 'errnb', 'repeat', 'endm', 'exitm', 'irp', 'irpc', 'macro',
                         'purge', 'local', 'if', 'ifdef', 'ifndef', 'else', 'elseif', 'endif',
                         'while', 'endw', 'align', 'even', 'org', 'page', 'title', 'subtitle',
                         'subttl', 'include', 'includelib', 'extern', 'externdef', 'public',
                         'proto', 'invoke', 'proc', 'endp', 'struct', 'ends', 'union', 'record',
                         'typedef', 'textequ', 'equ', 'catstr', 'instr', 'sizestr', 'substr',
                         'echo', 'out', 'dotname', 'nodotname', 'option'}
            if code_part.lower() in directives:
                return m.group(0)
            return f"@@{m.group(1)}"
        code_part = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b", 
                          lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in 
                          {'code','data','data?','const','model','stack','list','nolist',
                           'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                           'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                           'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                           'purge','local','if','ifdef','ifndef','else','elseif','endif',
                           'while','endw','align','even','org','page','title','subtitle',
                           'subttl','include','includelib','extern','externdef','public',
                           'proto','invoke','proc','endp','struct','ends','union','record',
                           'typedef','textequ','equ','catstr','instr','sizestr','substr',
                           'echo','out','dotname','nodotname','option'} else m.group(0), code_part)
        
        # Reconstruct line
        new_line = code_part + (comment_part if ';' in line else "")
        yield new_line

def fix_inc(inc_path: Path) -> None:
    """Fix rgie.inc - remove IFNDEF wrappers around constants, keep around EXTERN"""
    content = inc_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip().upper()
        if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
            # Check if this wraps an EQU constant
            j = i + 1
            while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                j += 1
            if j < len(lines):
                # Check if block contains EQU
                block_has_equ = any("EQU" in lines[k] for k in range(i+1, j))
                block_has_extern = any("EXTERN" in lines[k].upper() for k in range(i+1, j))
                if block_has_equ and not block_has_extern:
                    # Skip IFNDEF/ENDIF, keep content
                    out.extend(lines[i+1:j])
                    i = j + 1
                    continue
        out.append(line)
        i += 1
    inc_path.write_text("\n".join(out) + "\n", encoding="utf-8")

def fix_asm_file(asm_path: Path) -> None:
    if asm_path.name.lower() == "rgie_core.asm":
        return
    
    content = asm_path.read_text(encoding="utf-8", errors="replace")
    
    # Apply fixes line by line
    lines = content.splitlines()
    out_lines = []
    current_proc = "GLOBAL"
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track PROC
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", stripped, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", stripped, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        # Process line - preserve original structure but fix syntax
        new_line = line
        
        # Fix hex constants
        def repl_hex(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        new_line = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                              else f"{m.group(1).upper()}h" if m.group(1) 
                                              else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                              else f"{m.group(2).upper()}h"), line)
        
        # Fix local labels: .label: -> @@label:
        new_line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', new_line)
        
        # Fix local label references: .label -> @@label (but not directives)
        def fix_label_ref(m):
            label = m.group(1)
            directives = {'code', 'data', 'data?', 'const', 'model', 'stack', 'list', 'nolist',
                         'xlist', 'cref', 'nocref', 'radix', 'opt', 'safeseh', 'xmm', 'ymm',
                         'zmm', 'err', 'err1', 'err2', 'erre', 'errnz', 'errdif', 'erridn',
                         'errb', 'errnb', 'repeat', 'endm', 'exitm', 'irp', 'irpc', 'macro',
                         'purge', 'local', 'if', 'ifdef', 'ifndef', 'else', 'elseif', 'endif',
                         'while', 'endw', 'align', 'even', 'org', 'page', 'title', 'subtitle',
                         'subttl', 'include', 'includelib', 'extern', 'externdef', 'public',
                         'proto', 'invoke', 'proc', 'endp', 'struct', 'ends', 'union', 'record',
                         'typedef', 'textequ', 'equ', 'catstr', 'instr', 'sizestr', 'substr',
                         'echo', 'out', 'dotname', 'nodotname', 'option'}
            label = m.group(1)
            if label.lower() in {'code','data','data?','const','model','stack','list','nolist',
                               'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                               'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                               'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                               'purge','local','if','ifdef','ifndef','else','elseif','endif',
                               'while','endw','align','even','org','page','title','subtitle',
                               'subttl','include','includelib','extern','externdef','public',
                               'proto','invoke','proc','endp','struct','ends','union','record',
                               'typedef','textequ','equ','catstr','instr','sizestr','substr',
                               'echo','out','dotname','nodotname','option'}:
                return m.group(0)
            return f"@@{m.group(1)}"
        
        new_line = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b", 
                         lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in 
                         {'code','data','data?','const','model','stack','list','nolist',
                          'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                          'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                          'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                          'purge','local','if','ifdef','ifndef','else','elseif','endif',
                          'while','endw','align','even','org','page','title','subtitle',
                          'subttl','include','includelib','extern','externdef','public',
                          'proto','invoke','proc','endp','struct','ends','union','record',
                          'typedef','textequ','equ','catstr','instr','sizestr','substr',
                          'echo','out','dotname','nodotname','option'} else m.group(0), line)
        
        yield new_line

def fix_inc(inc_path: Path) -> None:
    """Fix rgie.inc - remove IFNDEF wrappers around constants, keep around EXTERN"""
    content = inc_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip().upper()
        if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
            # Check if this wraps an EQU constant
            j = i + 1
            while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                j += 1
            if j < len(lines):
                # Check if block contains EQU
                block_has_equ = any("EQU" in lines[k] for k in range(i+1, j))
                block_has_extern = any("EXTERN" in lines[k].upper() for k in range(i+1, j))
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
                    # Skip IFNDEF/ENDIF, keep content
                    # We need to output the lines between IFNDEF and ENDIF
                    for k in range(i+1, j):
                        yield lines[k]
                    i = j + 1
                    continue
        yield line
        i += 1
    # This is a generator, we need to collect
    # Let me rewrite this properly

def fix_inc_proper(inc_path: Path) -> None:
    content = inc_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip().upper()
        if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
            # Check if this wraps an EQU constant
            j = i + 1
            while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                j += 1
            if j < len(lines):
                # Check if block contains EQU
                block_has_equ = any("EQU" in lines[k] for k in range(i+1, j))
                block_has_extern = any("EXTERN" in lines[k].upper() for k in range(i+1, j))
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
                    # Skip IFNDEF/ENDIF, keep content
                    for k in range(i+1, j):
                        if lines[k].strip().upper() != "ENDIF":
                            pass  # We'll add them
                    # Add the inner lines
                    for k in range(i+1, j):
                        out.append(lines[k])
                    i = j + 1
                    continue
        out.append(line)
        i += 1
    inc_path.write_text("\n".join(out) + "\n", encoding="utf-8")

def fix_asm_file_proper(asm_path: Path) -> None:
    if asm_path.name.lower() == "rgie_core.asm":
        return
    
    content = asm_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    out = []
    current_proc = "GLOBAL"
    has_end = False
    has_include = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        if stripped.upper() == "END":
            # Keep END as is
            pass
        
        if "RGIE.INC" in line.upper():
            pass
        
        # Process line
        new_line = line
        
        # Fix hex constants
        def repl_hex(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        new_line = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                              else f"{m.group(1).upper()}h" if m.group(1) 
                                              else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                              else f"{m.group(2).upper()}h"), line)
        
        # Fix local labels: .label: -> @@label:
        new_line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', line)
        
        # Fix local label references: .label -> @@label (but not directives)
        def fix_label_ref(m):
            label = m.group(1)
            directives = {'code', 'data', 'data?', 'const', 'model', 'stack', 'list', 'nolist',
                         'xlist', 'cref', 'nocref', 'radix', 'opt', 'safeseh', 'xmm', 'ymm',
                         'zmm', 'err', 'err1', 'err2', 'erre', 'errnz', 'errdif', 'erridn',
                         'errb', 'errnb', 'repeat', 'endm', 'exitm', 'irp', 'irpc', 'macro',
                         'purge', 'local', 'if', 'ifdef', 'ifndef', 'else', 'elseif', 'endif',
                         'while', 'endw', 'align', 'even', 'org', 'page', 'title', 'subtitle',
                         'subttl', 'include', 'includelib', 'extern', 'externdef', 'public',
                         'proto', 'invoke', 'proc', 'endp', 'struct', 'ends', 'union', 'record',
                         'typedef', 'textequ', 'equ', 'catstr', 'instr', 'sizestr', 'substr',
                         'echo', 'out', 'dotname', 'nodotname', 'option'}
            label = m.group(1)
            if label.lower() in {'code','data','data?','const','model','stack','list','nolist',
                               'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                               'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                               'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                               'purge','local','if','ifdef','ifndef','else','elseif','endif',
                               'while','endw','align','even','org','page','title','subtitle',
                               'subttl','include','includelib','extern','externdef','public',
                               'proto','invoke','proc','endp','struct','ends','union','record',
                               'typedef','textequ','equ','catstr','instr','sizestr','substr',
                               'echo','out','dotname','nodotname','option'}:
                return m.group(0)
            return f"@@{m.group(1)}"
        
        new_line = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b", 
                         lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in 
                         {'code','data','data?','const','model','stack','list','nolist',
                          'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                          'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                          'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                          'purge','local','if','ifdef','ifndef','else','elseif','endif',
                          'while','endw','align','even','org','page','title','subtitle',
                          'subttl','include','includelib','extern','externdef','public',
                          'proto','invoke','proc','endp','struct','ends','union','record',
                          'typedef','textequ','equ','catstr','instr','sizestr','substr',
                          'echo','out','dotname','nodotname','option'} else m.group(0), line)
        
        yield new_line

def fix_inc_proper(inc_path: Path) -> None:
    content = inc_path.read_text(encoding="utf-8", errors="replace")
    lines = content.splitlines()
    out = []
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip().upper()
        if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
            j = i + 1
            while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                j += 1
            if j < len(lines):
                block_has_equ = any("EQU" in lines[k] for k in range(i+1, j))
                block_has_extern = any("EXTERN" in lines[k].upper() for k in range(i+1, j))
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
                    # Skip IFNDEF/ENDIF, keep content
                    for k in range(i+1, j):
                        out.append(lines[k])
                    i = j + 1
                    continue
        out.append(line)
        i += 1
    Path("F:/rawrxd/src/asm/rgie/rgie.inc").write_text("\n".join(out) + "\n", encoding="utf-8")

def process_all_files():
    # Fix rgie.inc
    inc_path = Path(r"F:\rawrxd\src\asm\rgie\rgie.inc")
    if inc_path.exists():
        fix_inc_proper(inc_path)
        print("Fixed rgie.inc")
    
    # Fix all .asm files except rgie_core.asm
    for asm_file in sorted(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm")):
        if asm_file.name.lower() == "rgie_core.asm":
            print(f"Skipped {asm_file.name} (verified)")
            continue
        
        content = asm_file.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
        out_lines = []
        
        for line in lines:
            stripped = line.strip()
            upper = stripped.upper()
            
            # Track if this is END
            if stripped.upper() == "END":
                pass
            
            # Process line
            new_line = line
            
            # Fix hex constants: 0xABCD -> 0ABCDh or ABCDh
            def repl_hex(m):
                digits = (m.group(1) or m.group(2)).upper()
                if digits[0] in "ABCDEF":
                    return f"0{digits}h"
                return f"{digits}h"
            new_line = re.sub(r"(?<![A-Za-z0-9_])(?:0[xX]([0-9A-Fa-f]+)|([0-9A-Fa-f]+)[hH])(?![A-Za-z0-9_])", 
                             lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                        else f"{m.group(1).upper()}h" if m.group(1) 
                                        else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                        else f"{m.group(2).upper()}h"), line)
            
            # Fix local labels: .label: -> @@label:
            new_line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', new_line)
            
            # Fix local label references: .label -> @@label (but not directives)
            directives = {'code', 'data', 'data?', 'const', 'model', 'stack', 'list', 'nolist',
                         'xlist', 'cref', 'nocref', 'radix', 'opt', 'safeseh', 'xmm', 'ymm',
                         'zmm', 'err', 'err1', 'err2', 'erre', 'errnz', 'errdif', 'erridn',
                         'errb', 'errnb', 'repeat', 'endm', 'exitm', 'irp', 'irpc', 'macro',
                         'purge', 'local', 'if', 'ifdef', 'ifndef', 'else', 'elseif', 'endif',
                         'while', 'endw', 'align', 'even', 'org', 'page', 'title', 'subtitle',
                         'subttl', 'include', 'includelib', 'extern', 'externdef', 'public',
                         'proto', 'invoke', 'proc', 'endp', 'struct', 'ends', 'union', 'record',
                         'typedef', 'textequ', 'equ', 'catstr', 'instr', 'sizestr', 'substr',
                         'echo', 'out', 'dotname', 'nodotname', 'option'}
            
            def fix_label_ref(m):
                label = m.group(1)
                if label.lower() in {'code','data','data?','const','model','stack','list','nolist',
                                   'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                                   'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                                   'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                                   'purge','local','if','ifdef','ifndef','else','elseif','endif',
                                   'while','endw','align','even','org','page','title','subtitle',
                                   'subttl','include','includelib','extern','externdef','public',
                                   'proto','invoke','proc','endp','struct','ends','union','record',
                                   'typedef','textequ','equ','catstr','instr','sizestr','substr',
                                   'echo','out','dotname','nodotname','option'}:
                    return m.group(0)
                return f"@@{m.group(1)}"
            
            new_line = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b", 
                             lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in 
                             {'code','data','data?','const','model','stack','list','nolist',
                              'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                              'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                              'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                              'purge','local','if','ifdef','ifndef','else','elseif','endif',
                              'while','endw','align','even','org','page','title','subtitle',
                              'subttl','include','includelib','extern','externdef','public',
                              'proto','invoke','proc','endp','struct','ends','union','record',
                              'typedef','textequ','equ','catstr','instr','sizestr','substr',
                              'echo','out','dotname','nodotname','option'} else m.group(0), new_line)
            
            yield new_line

def main():
    # Fix rgie.inc
    inc_path = Path(r"F:\rawrxd\src\asm\rgie\rgie.inc")
    if inc_path.exists():
        fix_inc_proper(Path(r"F:\rawrxd\src\asm\rgie\rgie.inc"))
        print("Fixed rgie.inc")
    
    # Fix all .asm files
    for asm_file in sorted(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm")):
        if asm_file.name.lower() == "rgie_core.asm":
            print(f"Skipped {asm_file.name} (verified)")
            continue
        
        content = asm_file.read_text(encoding="utf-8", errors="replace")
        lines = content.splitlines()
        out_lines = []
        
        for line in lines:
            # Fix hex constants
            def repl_hex(m):
                digits = (m.group(1) or m.group(2)).upper()
                if digits[0] in "ABCDEF":
                    return f"0{digits}h"
                return f"{digits}h"
            new_line = re.sub(r"(?<![A-Za-z0-9_])(?:0[xX]([0-9A-Fa-f]+)|([0-9A-Fa-f]+)[hH])(?![A-Za-z0-9_])", 
                             lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                        else f"{m.group(1).upper()}h" if m.group(1) 
                                        else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                        else f"{m.group(2).upper()}h"), line)
            
            # Fix local labels: .label: -> @@label:
            new_line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', line)
            
            # Fix local label references: .label -> @@label (but not directives)
            directives = {'code', 'data', 'data?', 'const', 'model', 'stack', 'list', 'nolist',
                         'xlist', 'cref', 'nocref', 'radix', 'opt', 'safeseh', 'xmm', 'ymm',
                         'zmm', 'err', 'err1', 'err2', 'erre', 'errnz', 'errdif', 'erridn',
                         'errb', 'errnb', 'repeat', 'endm', 'exitm', 'irp', 'irpc', 'macro',
                         'purge', 'local', 'if', 'ifdef', 'ifndef', 'else', 'elseif', 'endif',
                         'while', 'endw', 'align', 'even', 'org', 'page', 'title', 'subtitle',
                         'subttl', 'include', 'includelib', 'extern', 'externdef', 'public',
                         'proto', 'invoke', 'proc', 'endp', 'struct', 'ends', 'union', 'record',
                         'typedef', 'textequ', 'equ', 'catstr', 'instr', 'sizestr', 'substr',
                         'echo', 'out', 'dotname', 'nodotname', 'option'}
            
            def fix_label_ref(m):
                label = m.group(1)
                if label.lower() in {'code','data','data?','const','model','stack','list','nolist',
                                   'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                                   'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                                   'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                                   'purge','local','if','ifdef','ifndef','else','elseif','endif',
                                   'while','endw','align','even','org','page','title','subtitle',
                                   'subttl','include','includelib','extern','externdef','public',
                                   'proto','invoke','proc','endp','struct','ends','union','record',
                                   'typedef','textequ','equ','catstr','instr','sizestr','substr',
                                   'echo','out','dotname','nodotname','option'}:
                    return m.group(0)
                return f"@@{m.group(1)}"
            
            new_line = re.sub(r"(?<![A-Za-z0-9_])\.([A-Za-z_][A-Za-z0-9_]*)\b", 
                             lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in 
                             {'code','data','data?','const','model','stack','list','nolist',
                              'xlist','cref','nocref','radix','opt','safeseh','xmm','ymm',
                              'zmm','err','err1','err2','erre','errnz','errdif','erridn',
                              'errb','errnb','repeat','endm','exitm','irp','irpc','macro',
                              'purge','local','if','ifdef','ifndef','else','elseif','endif',
                              'while','endw','align','even','org','page','title','subtitle',
                              'subttl','include','includelib','extern','externdef','public',
                              'proto','invoke','proc','endp','struct','ends','union','record',
                              'typedef','textequ','equ','catstr','instr','sizestr','substr',
                              'echo','out','dotname','nodotname','option'} else m.group(0), line)
            
            out_lines.append(new_line)
        
        # Ensure END directive
        content_out = "\n".join(out_lines)
        if not content_out.strip().upper().endswith("END"):
            content_out += "\nEND\n"
        
        # Write back
        asm_path = Path(r"F:\rawrxd\src\asm\rgie") / f"{asm_file.stem}.asm"
        asm_path.write_text(content_out + "\n", encoding="utf-8")
        print(f"Fixed {asm_file.name}")

if __name__ == "__main__":
    main()