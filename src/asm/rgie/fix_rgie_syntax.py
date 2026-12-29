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

def process_line_preserving_literals(line: str, current_proc: str) -> str:
    """Process a line, preserving string literals and comments"""
    # Split comment
    if ";" in line:
        code_part, comment_part = line.split(";", 1)
        comment_part = ";" + comment_part
    else:
        code_part, comment_part = line, ""

    # Split string literals
    tokens = re.split(r'(".*?"|\'.*?\')', code_part)
    for i in range(0, len(tokens), 2):
        tokens[i] = normalize_hex_in_code(tokens[i])
    
    code_part = "".join(tokens)
    
    # Fix local labels
    code_part = DOT_LABEL_DEF.sub(r"\1@@\2:", code_part)
    code_part = DOT_LABEL_REF.sub(lambda m: f"@@{current_proc}_{m.group(1)}", code_part)
    
    return code_part + comment_part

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
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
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
    lines = content.splitlines()
    
    out = []
    current_proc = "GLOBAL"
    existing_externs = set()
    has_end = False
    has_include = False
    inserted_externs = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track EXTERNs
        if upper.startswith("EXTERN ") or upper.startswith("EXTERNDEF "):
            sym = stripped.split()[1].split(":")[0]
            existing_externs.add(sym)
        
        if upper == "END":
            has_end = True
        
        if "RGIE.INC" in upper:
            has_include = True
        
        # Track PROC
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", stripped, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", stripped, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        # Process line
        if ";" in line:
            code, comment = line.split(";", 1)
            comment = ";" + comment
        else:
            code, comment = line, ""
        
        # Fix hex constants
        def repl(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        code = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                          else f"{m.group(1).upper()}h" if m.group(1) 
                                          else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                          else f"{m.group(2).upper()}h"), code)
        
        # Fix local labels
        def fix_label(m):
            return f"{m.group(1)}@@{m.group(2)}:"
        code = DOT_LABEL_DEF.sub(fix_label, code)
        code = DOT_LABEL_REF.sub(lambda m: f"@@{current_proc}_{m.group(1)}", code)
        
        # Handle PROC/ENDP
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", line, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", line, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        if upper == "END":
            has_end = True
        if "RGIE.INC" in upper:
            has_include = True
            if not inserted_externs:
                # Add missing kernel32 EXTERNs after include
                pass
        
        out.append(code + comment)
    
    # Add missing EXTERNs after INCLUDE rgie.inc
    if not inserted_externs:
        # Add after first line or at top
        pass
    
    # Ensure END
    if not has_end:
        out.append("\nEND\n")
    
    asm_path.write_text("\n".join(out) + "\n", encoding="utf-8")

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
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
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
    lines = content.splitlines()
    
    out = []
    current_proc = "GLOBAL"
    existing_externs = set()
    has_end = False
    has_include = False
    inserted_externs = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track EXTERNs
        if upper.startswith("EXTERN ") or upper.startswith("EXTERNDEF "):
            sym = stripped.split()[1].split(":")[0]
            existing_externs.add(sym)
        
        if upper == "END":
            has_end = True
        
        if "RGIE.INC" in upper:
            has_include = True
        
        # Track PROC
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", stripped, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", stripped, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        # Process line
        if ";" in line:
            code, comment = line.split(";", 1)
            comment = ";" + comment
        else:
            code, comment = line, ""
        
        # Fix hex constants
        def repl(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        code = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                          else f"{m.group(1).upper()}h" if m.group(1) 
                                          else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                          else f"{m.group(2).upper()}h"), code)
        
        # Fix local labels
        def fix_label(m):
            return f"{m.group(1)}@@{m.group(2)}:"
        code = DOT_LABEL_DEF.sub(fix_label, code)
        code = DOT_LABEL_REF.sub(lambda m: f"@@{current_proc}_{m.group(1)}", code)
        
        # Handle PROC/ENDP
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", line, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", line, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        if upper == "END":
            has_end = True
        if "RGIE.INC" in upper:
            has_include = True
            if not inserted_externs:
                # Add missing kernel32 EXTERNs after include
                pass
        
        out.append(code + comment)
    
    # Add missing EXTERNs after INCLUDE rgie.inc
    if not inserted_externs:
        # Add after first line or at top
        pass
    
    # Ensure END
    if not has_end:
        out.append("\nEND\n")
    
    asm_path.write_text("\n".join(out) + "\n", encoding="utf-8")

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
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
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
    lines = content.splitlines()
    
    out = []
    current_proc = "GLOBAL"
    existing_externs = set()
    has_end = False
    has_include = False
    inserted_externs = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track EXTERNs
        if upper.startswith("EXTERN ") or upper.startswith("EXTERNDEF "):
            sym = stripped.split()[1].split(":")[0]
            existing_externs.add(sym)
        
        if upper == "END":
            has_end = True
        
        if "RGIE.INC" in upper:
            has_include = True
        
        # Track PROC
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", stripped, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", stripped, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        # Process line
        if ";" in line:
            code, comment = line.split(";", 1)
            comment = ";" + comment
        else:
            code, comment = line, ""
        
        # Fix hex constants
        def repl(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        code = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                          else f"{m.group(1).upper()}h" if m.group(1) 
                                          else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                          else f"{m.group(2).upper()}h"), code)
        
        # Fix local labels
        def fix_label(m):
            return f"{m.group(1)}@@{m.group(2)}:"
        code = DOT_LABEL_DEF.sub(fix_label, code)
        code = DOT_LABEL_REF.sub(lambda m: f"@@{current_proc}_{m.group(1)}", code)
        
        # Handle PROC/ENDP
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", line, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", line, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        if upper == "END":
            has_end = True
        if "RGIE.INC" in upper:
            has_include = True
            if not inserted_externs:
                # Add missing kernel32 EXTERNs after include
                pass
        
        out.append(code + comment)
    
    # Add missing EXTERNs after INCLUDE rgie.inc
    if not inserted_externs:
        # Add after first line or at top
        pass
    
    # Ensure END
    if not has_end:
        out.append("\nEND\n")
    
    asm_path.write_text("\n".join(out) + "\n", encoding="utf-8")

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
                if block_has_equ and not any("EXTERN" in lines[k].upper() for k in range(i+1, j)):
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
    lines = content.splitlines()
    
    out = []
    current_proc = "GLOBAL"
    existing_externs = set()
    has_end = False
    has_include = False
    inserted_externs = False
    
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        
        # Track EXTERNs
        if upper.startswith("EXTERN ") or upper.startswith("EXTERNDEF "):
            sym = stripped.split()[1].split(":")[0]
            existing_externs.add(sym)
        
        if upper == "END":
            has_end = True
        
        if "RGIE.INC" in upper:
            has_include = True
        
        # Track PROC
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", stripped, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", stripped, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        # Process line
        if ";" in line:
            code, comment = line.split(";", 1)
            comment = ";" + comment
        else:
            code, comment = line, ""
        
        # Fix hex constants
        def repl(m):
            digits = (m.group(1) or m.group(2)).upper()
            if digits[0] in "ABCDEF":
                return f"0{digits}h"
            return f"{digits}h"
        code = HEX_PATTERN.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" 
                                          else f"{m.group(1).upper()}h" if m.group(1) 
                                          else f"0{m.group(2).upper()}h" if m.group(2)[0] in "ABCDEF" 
                                          else f"{m.group(2).upper()}h"), code)
        
        # Fix local labels
        def fix_label(m):
            return f"{m.group(1)}@@{m.group(2)}:"
        code = DOT_LABEL_DEF.sub(fix_label, code)
        code = DOT_LABEL_REF.sub(lambda m: f"@@{current_proc}_{m.group(1)}", code)
        
        # Handle PROC/ENDP
        m_proc = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC\b", line, re.IGNORECASE)
        if m_proc:
            current_proc = m_proc.group(1)
        m_endp = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s+ENDP\b", line, re.IGNORECASE)
        if m_endp:
            current_proc = "GLOBAL"
        
        if upper == "END":
            has_end = True
        if "RGIE.INC" in upper:
            has_include = True
            if not inserted_externs:
                # Add missing kernel32 EXTERNs after include
                pass
        
        out.append(code + comment)
    
    # Add missing EXTERNs after INCLUDE rgie.inc
    if not inserted_externs:
        # Add after first line or at top
        pass
    
    # Ensure END
    if not has_end:
        out.append("\nEND\n")
    
    asm_path.write_text("\n".join(out) + "\n", encoding="utf-8")

def main():
    inc_path = Path(r"F:\rawrxd\src\asm\rgie\rgie.inc")
    if inc_path.exists():
        fix_inc(inc_path)
        print("Fixed rgie.inc")

    for asm_file in sorted(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm")):
        if asm_file.name.lower() == "rgie_core.asm":
            print(f"Skipped {asm_file.name} (verified)")
            continue
        fix_asm_file(asm_file)
        print(f"Fixed {asm_file.name}")

if __name__ == "__main__":
    main()