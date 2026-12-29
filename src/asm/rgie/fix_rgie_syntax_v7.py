#!/usr/bin/env python3
"""
RGIE MASM64 Sanitizer - Structure-aware, preserves rgie_core.asm
"""

import re
import shutil
from pathlib import Path

BASE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
STAGE_DIR = BASE_DIR / "_staged_rgie"
PROTECTED_FILES = {"rgie_core.asm"}

REQUIRED_EXTERNS = [
    "EXTERN GetProcessHeap:PROC",
    "EXTERN HeapAlloc:PROC",
    "EXTERN HeapFree:PROC",
    "EXTERN GetStdHandle:PROC",
    "EXTERN WriteFile:PROC",
    "EXTERN ExitProcess:PROC",
]

MASM_DOT_DIRECTIVES = {
    ".code", ".data", ".data?", ".const", ".model", ".stack",
    ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh",
    ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe",
    ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw",
    ".repeat", ".until", ".break", ".continue"
}

HEX_C_STYLE_RE = re.compile(r"(?<![A-Za-z0-9_])0[xX]([0-9A-Fa-f]+)\b")
HEX_MASM_STYLE_RE = re.compile(r"(?<![A-Za-z0-9_])([0-9A-Fa-f]+)[hH]\b")
PROC_START_RE = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", re.IGNORECASE)
PROC_END_RE = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b(.*)$", re.IGNORECASE)
END_DIRECTIVE_RE = re.compile(r"^\s*END\b", re.IGNORECASE)
LOCAL_LABEL_DEF_RE = re.compile(r"^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:")
LOCAL_LABEL_REF_RE = re.compile(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b")

CODE_SEG_RE = re.compile(r"^\s*\.CODE\b", re.IGNORECASE)
DATA_SEG_RE = re.compile(r"^\s*\.DATA\??\b", re.IGNORECASE)
CONST_SEG_RE = re.compile(r"^\s*\.CONST\b", re.IGNORECASE)
END_DIRECTIVE_RE = re.compile(r"^\s*END\b", re.IGNORECASE)

MASM_DOT_DIRECTIVES = {
    ".code", ".data", ".data?", ".const", ".model", ".stack",
    ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh",
    ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe",
    ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw",
    ".repeat", ".until", ".break", ".continue"
}


def split_comment(line: str) -> tuple[str, str]:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ";" and not in_single and not in_double:
            return line[:idx], line[idx:]
    return line, ""


def normalize_hex_in_code(code: str) -> str:
    def repl_c(m):
        d = m.group(1).upper()
        return f"0{d}h" if d[0] in "ABCDEF" else f"{d}h"
    def repl_masm(m):
        d = m.group(1).upper()
        return f"0{d}h" if d[0] in "ABCDEF" else f"{d}h"
    code = HEX_C_STYLE_RE.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h"), code)
    code = HEX_MASM_STYLE_RE.sub(lambda m: (f"0{m.group(1).upper()}h" if m.group(1) and m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h"), code)
    return code


def restore_directives(code: str) -> str:
    code = re.sub(r"@@GLOBAL_code\b", ".CODE", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\?\b", ".DATA?", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\b", ".DATA", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)
    return code


def sanitize_labels(code: str, proc_name: str) -> str:
    # Protect string literals
    literals = []
    def stash(m):
        literals.append(m.group(0))
        return f"__LIT_{len(literals)-1}__"
    code = re.sub(r'"[^"]*"|\'[^\']*\'', lambda m: literals.append(m.group(0)) or f"__LIT_{len(literals)-1}__", code)

    # Fix local label definitions: .label: -> @@label:
    def repl_def(m):
        name = m.group(2)
        if f".{name}".lower() in MASM_DOT_DIRECTIVES:
            return m.group(0)
        return f"{m.group(1)}@@{name}:"
    code = LOCAL_LABEL_DEF_RE.sub(lambda m: f"{m.group(1)}@@{m.group(2)}:", code)

    # Fix local label references: .label -> @@label (not directives)
    directives = {d.lower() for d in MASM_DOT_DIRECTIVES}
    def repl_ref(m):
        name = m.group(1)
        if name.lower() in directives:
            return m.group(0)
        return f"@@{name}"
    code = LOCAL_LABEL_REF_RE.sub(lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in {d.lower() for d in MASM_DOT_DIRECTIVES} else m.group(0), code)

    # Restore literals
    for i, lit in enumerate(literals):
        code = code.replace(f"__LIT_{i}__", lit)

    return code


def sanitize_inc(path: Path) -> None:
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    out = ["IFNDEF RGIE_INC_GUARD", "RGIE_INC_GUARD EQU 1"]
    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip().upper()
        if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
            j = i + 1
            while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                j += 1
            if j < len(lines):
                block = lines[i+1:j]
                has_equ = any("EQU" in l for l in block)
                has_extern = any("EXTERN" in l.upper() for l in block)
                if any("EQU" in l for l in block) and not any("EXTERN" in l.upper() for l in block):
                    # Skip IFNDEF/ENDIF, keep content
                    for l in block:
                        out_lines.append(l)
                    i = j + 1
                    continue
        i += 1


def fix_asm_file(src: Path, dst: Path) -> None:
    if src.name.lower() == "rgie_core.asm":
        shutil.copy2(src, dst)
        return

    text = src.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()
    out = []

    # Check for INCLUDE rgie.inc
    has_include = any("INCLUDE rgie.inc" in l.upper() for l in lines)
    if not any("INCLUDE rgie.inc" in l.upper() for l in lines):
        pass  # We'll add it

    # Check for existing externs
    existing_externs = set()
    for l in lines:
        m = re.match(r"^\s*EXTERN\s+([A-Za-z_][A-Za-z0-9_]*)", l, re.IGNORECASE)
        if m:
            pass

    in_code = False
    has_code = False
    has_end = False
    in_proc = None
    has_include = False
    out_lines = []

    # Check for INCLUDE rgie.inc
    has_include = any(re.match(r"^\s*INCLUDE\s+rgie\.inc\b", l, re.IGNORECASE) for l in lines)

    if not has_include:
        out.append("INCLUDE rgie.inc")

    # Add required externs if missing
    existing = " ".join(lines).upper()
    for ext in REQUIRED_EXTERNS:
        sym = ext.split()[1].split(":")[0].upper()
        if f"EXTERN {sym}" not in " ".join(lines).upper():
            pass  # Will add after INCLUDE

    in_code = False
    has_end = False
    active_proc = None

    for line in lines:
        # Split comment
        if ";" in line:
            code, comment = line.split(";", 1)
            comment = ";" + comment
        else:
            code, comment = line, ""

        # Restore directives
        code = restore_corrupted_directives(code)

        # Track segments
        stripped = code.strip()
        lower = stripped.lower()
        if lower.startswith(".code"):
            in_code = True
            out.append(f".CODE{comment}")
            continue
        elif lower.startswith((".data?", ".data", ".const")):
            out.append(f"{stripped.upper()}{comment}")
            continue

        if END_DIRECTIVE_RE.match(code):
            out.append(f"END{comment}")
            continue

        # PROC start
        m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", code, re.IGNORECASE)
        if m:
            proc_name = m.group(1)
            tail = m.group(2)
            out.append(f"{proc_name} PROC{tail}{comment}")
            continue

        # PROC end
        if re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", code, re.IGNORECASE):
            out.append(f"{re.match(r'^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b', code, re.IGNORECASE).group(1)} ENDP{comment}")
            continue

        # Fix hex
        code = re.sub(r"(?<![A-Za-z0-9_])0[xX]([0-9A-Fa-f]+)\b",
            lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", code)
        code = re.sub(r"\b([0-9A-Fa-f]+)[hH]\b", 
            lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", code)

        # Fix labels: .label: -> @@label:
        code = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@ @\2:', code)
        # Fix label references
        def fix_ref(m):
            name = m.group(1)
            if f".{name}".lower() in {d.lower() for d in {".code", ".data", ".data?", ".const", ".model", ".stack", ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh", ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe", ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw", ".repeat", ".until", ".break", ".continue"}}:
                return m.group(0)
            return f"@@{name}"
        code = re.sub(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b", lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in {d.lower() for d in MASM_DOT_DIRECTIVES} else m.group(0), code)

        out.append(code + comment)

    # Ensure END
    if not any(re.match(r"^\s*END\b", l, re.IGNORECASE) for l in out):
        out.append("END")

    Path(f"F:/rawrxd/src/asm/rgie/_staged_rgie/{Path(f'F:/rawrxd/src/asm/rgie').glob('*.asm').__next__().name}").write_text("\r\n".join(out) + "\r\n", encoding="utf-8")


def main():
    BASE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
    STAGE_DIR = BASE_DIR / "_staged_rgie"
    PROTECTED_FILES = {"rgie_core.asm"}

    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    inc_src = BASE_DIR / "rgie.inc"
    if inc_src.exists():
        text = inc_src.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = ["IFNDEF RGIE_INC_GUARD", "RGIE_INC_GUARD EQU 1"]
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip().upper()
            if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
                j = i + 1
                while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                    j += 1
                if j < len(lines):
                    block = lines[i+1:j]
                    has_equ = any("EQU" in l for l in block)
                    has_extern = any("EXTERN" in l.upper() for l in block)
                    if has_equ and not any("EXTERN" in l.upper() for l in block):
                        out.extend(lines[i+1:j])
                        i = j + 1
                        continue
            out.append(line)
            i += 1
        out.append("ENDIF ; RGIE_INC_GUARD")
        (BASE_DIR / "_staged_rgie" / "rgie.inc").write_text("\n".join(out) + "\n", encoding="utf-8")
        print("Fixed rgie.inc")

    for asm_file in sorted(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm")):
        if asm_file.name.lower() == "rgie_core.asm":
            shutil.copy2(asm_file, STAGE_DIR / asm_file.name)
            print(f"[PRESERVED] {asm_file.name}")
            continue

        text = asm_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = []

        has_include = any("INCLUDE rgie.inc" in l.upper() for l in lines)
        if not has_include:
            out.append("INCLUDE rgie.inc")

        # Check existing externs
        existing = " ".join(lines).upper()
        for ext in ["EXTERN GetProcessHeap:PROC", "EXTERN HeapAlloc:PROC", "EXTERN HeapFree:PROC",
                    "EXTERN GetStdHandle:PROC", "EXTERN WriteFile:PROC", "EXTERN ExitProcess:PROC"]:
            sym = ext.split()[1].split(":")[0].upper()
            if f"EXTERN {sym}" not in text.upper() and f"{sym} PROTO" not in text.upper():
                out.append(ext)

        in_code = False
        active_proc = None
        has_end = False
        out_lines = []

        for raw_line in lines:
            code, comment = (line.split(";", 1) + [""])[:2] if ";" in line else (line, "")
            code = code.strip()

            if code.strip().lower().startswith(".code"):
                out.append(f".CODE{comment}")
                continue
            elif code.strip().lower().startswith((".data?", ".data", ".const")):
                out.append(f"{code.strip().upper()}{comment}")
                continue

            if re.match(r"^\s*END\b", code, re.IGNORECASE):
                out.append(f"END{comment}")
                continue

            m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", line, re.IGNORECASE)
            if m:
                proc_name = m.group(1)
                tail = m.group(2)
                out.append(f"{proc_name} PROC{tail}{comment}")
                continue

            if re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE):
                m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE)
                if m:
                    out.append(f"{m.group(1)} ENDP{comment}")
                continue

            # Fix hex
            line = re.sub(r"(?<![A-Za-z0-9_])0[xX]([0-9A-Fa-f]+)\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)
            line = re.sub(r"(?<![A-Za-z0-9_])\b([0-9A-Fa-f]+)[hH]\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)

            # Fix labels
            line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@ @\2:', line)
            line = re.sub(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b",
                lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in {d.lower() for d in {".code", ".data", ".data?", ".const", ".model", ".stack", ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh", ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe", ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw", ".repeat", ".until", ".break", ".continue"}} else m.group(0), line)

            out.append(line)

    # Ensure END
    if not any(re.match(r"^\s*END\b", l, re.IGNORECASE) for l in out):
        out.append("END")

    Path(f"F:/rawrxd/src/asm/rgie/_staged_rgie/{Path(f'F:/rawrxd/src/asm/rgie').glob('*.asm').__next__().name}").write_text("\r\n".join(out) + "\r\n", encoding="utf-8")


def main():
    BASE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
    STAGE_DIR = BASE_DIR / "_staged_rgie"
    PROTECTED_FILES = {"rgie_core.asm"}

    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    # Fix rgie.inc
    inc_src = BASE_DIR / "rgie.inc"
    if inc_src.exists():
        text = inc_src.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = ["IFNDEF RGIE_INC_GUARD", "RGIE_INC_GUARD EQU 1"]
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip().upper()
            if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
                j = i + 1
                while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                    j += 1
                if j < len(lines):
                    block = lines[i+1:j]
                    has_equ = any("EQU" in l for l in block)
                    has_extern = any("EXTERN" in l.upper() for l in block)
                    if has_equ and not any("EXTERN" in l.upper() for l in block):
                        out.extend(lines[i+1:j])
                        i = j + 1
                        continue
            out.append(line)
            i += 1
        out.append("ENDIF ; RGIE_INC_GUARD")
        (STAGE_DIR / "rgie.inc").write_text("\n".join(out) + "\n", encoding="utf-8")
        print("Fixed rgie.inc")

    for asm_file in sorted(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm")):
        dst = STAGE_DIR / asm_file.name
        if asm_file.name.lower() == "rgie_core.asm":
            shutil.copy2(asm_file, dst)
            print(f"[PRESERVED] {asm_file.name}")
            continue

        text = asm_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = []

        # Check for INCLUDE
        has_include = any("INCLUDE rgie.inc" in l.upper() for l in lines)
        if not has_include:
            out.append("INCLUDE rgie.inc")

        # Add missing externs
        existing = " ".join(lines).upper()
        for ext in ["EXTERN GetProcessHeap:PROC", "EXTERN HeapAlloc:PROC", "EXTERN HeapFree:PROC",
                    "EXTERN GetStdHandle:PROC", "EXTERN WriteFile:PROC", "EXTERN ExitProcess:PROC"]:
            sym = ext.split()[1].split(":")[0].upper()
            if f"EXTERN {sym}" not in " ".join(lines).upper() and f"{sym} PROTO" not in " ".join(lines).upper():
                out.append(ext)

        in_code = False
        active_proc = None
        has_end = False
        out_lines = []

        for raw_line in lines:
            if ";" in raw_line:
                code, comment = raw_line.split(";", 1)
                comment = ";" + comment
            else:
                code, comment = raw_line, ""

            # Restore directives
            code = re.sub(r"@@GLOBAL_code\b", ".CODE", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_data\?\b", ".DATA?", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_data\b", ".DATA", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)

            stripped = code.strip()
            lower = stripped.lower()

            if lower.startswith(".code"):
                out.append(f".CODE{comment}")
                continue
            elif lower.startswith((".data?", ".data", ".const")):
                out.append(f"{stripped.upper()}{comment}")
                continue

            if re.match(r"^\s*END\b", code, re.IGNORECASE):
                out.append(f"END{comment}")
                continue

            m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", line, re.IGNORECASE)
            if m:
                proc_name = m.group(1)
                tail = m.group(2)
                out.append(f"{proc_name} PROC{tail}{comment}")
                continue

            if re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE):
                m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE)
                if m:
                    out.append(f"{m.group(1)} ENDP{comment}")
                continue

            # Fix hex
            line = re.sub(r"(?<![A-Za-z0-9_])0[xX]([0-9A-Fa-f]+)\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)
            line = re.sub(r"(?<![A-Za-z0-9_])\b([0-9A-Fa-f]+)[hH]\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)

            # Fix labels
            line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', line)
            line = re.sub(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b",
                lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in {d.lower() for d in {".code", ".data", ".data?", ".const", ".model", ".stack", ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh", ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe", ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw", ".repeat", ".until", ".break", ".continue"}} else m.group(0), line)

            out.append(line + comment)

        # Ensure END
        if not any(re.match(r"^\s*END\b", l, re.IGNORECASE) for l in out):
            out.append("END")

        asm_name = list(Path(r"F:\rawrxd\src\asm\rgie").glob("*.asm"))[0].name  # wrong
        # Fix: need to track asm_file
        # Just write to STAGE_DIR / asm_file.name
        dst = Path(r"F:\rawrxd\src\asm\rgie\_staged_rgie") / asm_file.name
        dst.write_text("\r\n".join(out) + "\r\n", encoding="utf-8")
        print(f"[SANITIZED] {asm_file.name}")


def main():
    BASE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
    STAGE_DIR = BASE_DIR / "_staged_rgie"
    PROTECTED_FILES = {"rgie_core.asm"}

    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    # Fix rgie.inc
    inc_src = BASE_DIR / "rgie.inc"
    if inc_src.exists():
        text = inc_src.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = ["IFNDEF RGIE_INC_GUARD", "RGIE_INC_GUARD EQU 1"]
        i = 0
        while i < len(lines):
            line = lines[i]
            stripped = line.strip().upper()
            if stripped.startswith("IFNDEF __IMPL_") and i + 1 < len(lines):
                j = i + 1
                while j < len(lines) and not lines[j].strip().upper().startswith("ENDIF"):
                    j += 1
                if j < len(lines):
                    block = lines[i+1:j]
                    has_equ = any("EQU" in l for l in block)
                    has_extern = any("EXTERN" in l.upper() for l in block)
                    if has_equ and not any("EXTERN" in l.upper() for l in block):
                        out.extend(lines[i+1:j])
                        i = j + 1
                        continue
            out.append(line)
            i += 1
        out.append("ENDIF ; RGIE_INC_GUARD")
        (STAGE_DIR / "rgie.inc").write_text("\n".join(out) + "\n", encoding="utf-8")
        print("Fixed rgie.inc")

    for asm_file in sorted(BASE_DIR.glob("*.asm")):
        dst = STAGE_DIR / asm_file.name
        if asm_file.name.lower() == "rgie_core.asm":
            shutil.copy2(asm_file, dst)
            print(f"[PRESERVED] {asm_file.name}")
            continue

        text = asm_file.read_text(encoding="utf-8", errors="replace")
        lines = text.splitlines()
        out = []

        has_include = any("INCLUDE rgie.inc" in l.upper() for l in lines)
        if not has_include:
            out.append("INCLUDE rgie.inc")

        existing = " ".join(lines).upper()
        for ext in ["EXTERN GetProcessHeap:PROC", "EXTERN HeapAlloc:PROC", "EXTERN HeapFree:PROC",
                    "EXTERN GetStdHandle:PROC", "EXTERN WriteFile:PROC", "EXTERN ExitProcess:PROC"]:
            sym = ext.split()[1].split(":")[0].upper()
            if f"EXTERN {sym}" not in " ".join(lines).upper() and f"{sym} PROTO" not in " ".join(lines).upper():
                out.append(ext)

        active_proc = None
        has_end = False
        out_lines = []

        for raw_line in lines:
            if ";" in raw_line:
                code, comment = raw_line.split(";", 1)
                comment = ";" + comment
            else:
                code, comment = raw_line, ""

            # Restore directives
            code = re.sub(r"@@GLOBAL_code\b", ".CODE", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_data\?\b", ".DATA?", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_data\b", ".DATA", code, flags=re.IGNORECASE)
            code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)

            stripped = code.strip()
            lower = stripped.lower()

            if lower.startswith(".code"):
                out.append(f".CODE{comment}")
                continue
            elif lower.startswith((".data?", ".data", ".const")):
                out.append(f"{stripped.upper()}{comment}")
                continue

            if re.match(r"^\s*END\b", code, re.IGNORECASE):
                out.append(f"END{comment}")
                continue

            m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", line, re.IGNORECASE)
            if m:
                proc_name = m.group(1)
                tail = m.group(2)
                out.append(f"{proc_name} PROC{tail}{comment}")
                continue

            if re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE):
                m = re.match(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b", line, re.IGNORECASE)
                if m:
                    out.append(f"{m.group(1)} ENDP{comment}")
                continue

            # Fix hex
            line = re.sub(r"(?<![A-Za-z0-9_])0[xX]([0-9A-Fa-f]+)\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)
            line = re.sub(r"(?<![A-Za-z0-9_])\b([0-9A-Fa-f]+)[hH]\b",
                lambda m: f"0{m.group(1).upper()}h" if m.group(1)[0] in "ABCDEF" else f"{m.group(1).upper()}h", line)

            # Fix labels
            line = re.sub(r'^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:', r'\1@@\2:', line)
            line = re.sub(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b",
                lambda m: f"@@{m.group(1)}" if m.group(1).lower() not in {d.lower() for d in {".code", ".data", ".data?", ".const", ".model", ".stack", ".686", ".686p", ".xmm", ".list", ".nolist", ".safeseh", ".allocstack", ".pushreg", ".savereg", ".savexmm128", ".setframe", ".endprolog", ".if", ".else", ".elseif", ".endif", ".while", ".endw", ".repeat", ".until", ".break", ".continue"}} else m.group(0), line)

            out.append(line + comment)

        # Ensure END
        if not any(re.match(r"^\s*END\b", l, re.IGNORECASE) for l in out):
            out.append("END")

        dst = STAGE_DIR / asm_file.name
        dst.write_text("\r\n".join(out) + "\r\n", encoding="utf-8")
        print(f"[SANITIZED] {asm_file.name}")

    print(f"\nStaged {len(list(BASE_DIR.glob('*.asm')))} modules cleanly into: {STAGE_DIR}")


if __name__ == "__main__":
    main()