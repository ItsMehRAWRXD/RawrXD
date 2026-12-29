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

HEX_C_STYLE_RE = re.compile(r"\b0[xX]([0-9A-Fa-f]+)\b")
HEX_MASM_STYLE_RE = re.compile(r"\b([0-9A-Fa-f]+)[hH]\b")
PROC_START_RE = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+PROC\b(.*)$", re.IGNORECASE)
PROC_END_RE = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+ENDP\b(.*)$", re.IGNORECASE)
END_DIRECTIVE_RE = re.compile(r"^\s*END\b", re.IGNORECASE)
LOCAL_LABEL_DEF_RE = re.compile(r"^(\s*)\.([A-Za-z_][A-Za-z0-9_]*)\s*:")
LOCAL_LABEL_REF_RE = re.compile(r"(?<![A-Za-z0-9_@$?])\.([A-Za-z_][A-Za-z0-9_]*)\b")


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


def normalize_hex_tokens(code: str) -> str:
    def _c_to_masm(match: re.Match) -> str:
        digits = match.group(1).upper()
        if digits[0] in "ABCDEF":
            digits = "0" + digits
        return f"{digits}h"

    def _fix_masm_hex(match: re.Match) -> str:
        digits = match.group(1).upper()
        if digits[0] in "ABCDEF":
            digits = "0" + digits
        return f"{digits}h"

    code = HEX_C_STYLE_RE.sub(_c_to_masm, code)
    code = HEX_MASM_STYLE_RE.sub(_fix_masm_hex, code)
    return code


def restore_corrupted_directives(code: str) -> str:
    code = re.sub(r"@@GLOBAL_code\b", ".CODE", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\?\b", ".DATA?", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\b", ".DATA", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)
    return code


def sanitize_labels_outside_strings(code: str, active_proc: str | None) -> str:
    literals: list[str] = []

    def _stash_literal(match: re.Match) -> str:
        literals.append(match.group(0))
        return f"__STR_LIT_{len(literals) - 1}__"

    protected = re.sub(r'"[^"]*"|\'[^\']*\'', _stash_literal, code)

    prefix = f"@@{active_proc}_" if active_proc else "@@GLOBAL_"

    def _replace_def(match: re.Match) -> str:
        indent, name = match.group(1), match.group(2)
        if f".{name}".lower() in MASM_DOT_DIRECTIVES:
            return match.group(0)
        return f"{indent}{prefix}{name}:"

    protected = LOCAL_LABEL_DEF_RE.sub(_replace_def, protected)

    def _replace_ref(match: re.Match) -> str:
        name = match.group(1)
        if f".{name}".lower() in MASM_DOT_DIRECTIVES:
            return match.group(0)
        return f"{prefix}{name}"

    protected = LOCAL_LABEL_REF_RE.sub(_replace_ref, protected)

    for idx, lit in enumerate(literals):
        protected = protected.replace(f"__STR_LIT_{idx}__", lit)

    return protected


def sanitize_asm_file(src_path: Path, dst_path: Path) -> None:
    raw_text = src_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()

    has_include_rgie = any(
        re.match(r"^\s*INCLUDE\s+rgie\.inc\b", ln, re.IGNORECASE) for ln in lines
    )

    out_lines: list[str] = []
    if not any("INCLUDE rgie.inc" in ln.upper() for ln in raw_text.splitlines()):
        out_lines.append("INCLUDE rgie.inc")

    existing_upper = raw_text.upper()
    for ext in REQUIRED_EXTERNS:
        sym = ext.split()[1].split(":")[0].upper()
        if f"EXTERN {sym}" not in existing_upper and f"{sym} PROTO" not in existing_upper:
            out_lines.append(ext)

    in_code_segment = False
    active_proc: str | None = None
    has_end = False

    for raw_line in lines:
        code, comment = split_comment(raw_line)
        code = restore_corrupted_directives(code)

        stripped = code.strip()
        lower_stripped = stripped.lower()

        if lower_stripped.startswith(".code"):
            in_code_segment = True
            out_lines.append(f".CODE{comment}")
            continue
        elif lower_stripped.startswith((".data?", ".data", ".const")):
            if active_proc:
                out_lines.append(f"{active_proc} ENDP")
                active_proc = None
            in_code_segment = False
            out_lines.append(f"{stripped.upper()}{comment}")
            continue

        if END_DIRECTIVE_RE.match(code):
            if active_proc:
                out_lines.append(f"{active_proc} ENDP")
                active_proc = None
            has_end = True
            out_lines.append(f"END{comment}")
            break

        proc_start = PROC_START_RE.match(code)
        if proc_start:
            proc_name = proc_start.group(1)
            proc_tail = normalize_hex_tokens(proc_start.group(2))

            if active_proc:
                out_lines.append(f"{active_proc} ENDP")

            if not in_code_segment:
                out_lines.append(".CODE")
                in_code_segment = True

            active_proc = proc_name
            out_lines.append(f"{proc_name} PROC{proc_tail}{comment}")
            continue

        proc_end = PROC_END_RE.match(code)
        if proc_end:
            end_name = proc_end.group(1)
            if active_proc:
                out_lines.append(f"{active_proc} ENDP{comment}")
                active_proc = None
            else:
                out_lines.append(f"; [ORPHAN ENDP REMOVED] {end_name} ENDP{comment}")
            continue

        code = normalize_hex_tokens(code)
        code = sanitize_labels_outside_strings(code, active_proc)
        out_lines.append(f"{code}{comment}")

    if active_proc:
        out_lines.append(f"{active_proc} ENDP")

    if not has_end:
        out_lines.append("END")

    dst_path.write_text("\r\n".join(out_lines) + "\r\n", encoding="utf-8")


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


def normalize_hex_tokens(code: str) -> str:
    def _c_to_masm(match: re.Match) -> str:
        digits = match.group(1).upper()
        if digits[0] in "ABCDEF":
            digits = "0" + digits
        return f"{digits}h"

    def _fix_masm_hex(match: re.Match) -> str:
        digits = match.group(1).upper()
        if digits[0] in "ABCDEF":
            digits = "0" + digits
        return f"{digits}h"

    code = HEX_C_STYLE_RE.sub(_c_to_masm, code)
    code = HEX_MASM_STYLE_RE.sub(_fix_masm_hex, code)
    return code


def restore_corrupted_directives(code: str) -> str:
    code = re.sub(r"@@GLOBAL_code\b", ".CODE", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\?\b", ".DATA?", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_data\b", ".DATA", code, flags=re.IGNORECASE)
    code = re.sub(r"@@GLOBAL_const\b", ".CONST", code, flags=re.IGNORECASE)
    return code


def sanitize_labels_outside_strings(code: str, active_proc: str | None) -> str:
    literals: list[str] = []

    def _stash_literal(match: re.Match) -> str:
        literals.append(match.group(0))
        return f"__STR_LIT_{len(literals) - 1}__"

    protected = re.sub(r'"[^"]*"|\'[^\']*\'', _stash_literal, code)

    prefix = f"@@{active_proc}_" if active_proc else "@@GLOBAL_"

    def _replace_def(match: re.Match) -> str:
        indent, name = match.group(1), match.group(2)
        if f".{name}".lower() in MASM_DOT_DIRECTIVES:
            return match.group(0)
        return f"{indent}{prefix}{name}:"

    protected = LOCAL_LABEL_DEF_RE.sub(_replace_def, protected)

    def _replace_ref(match: re.Match) -> str:
        name = match.group(1)
        if f".{name}".lower() in MASM_DOT_DIRECTIVES:
            return match.group(0)
        return f"{prefix}{name}"

    protected = LOCAL_LABEL_REF_RE.sub(_replace_ref, protected)

    for idx, lit in enumerate(literals):
        protected = protected.replace(f"__STR_LIT_{idx}__", lit)

    return protected


def sanitize_asm_file(src_path: Path, dst_path: Path) -> None:
    raw_text = src_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()

    has_include_rgie = any(
        re.match(r"^\s*INCLUDE\s+rgie\.inc\b", ln, re.IGNORECASE) for ln in lines
    )

    out_lines: list[str] = []
    if not has_include_rgie:
        out_lines.append("INCLUDE rgie.inc")

    existing_upper = raw_text.upper()
    for ext in REQUIRED_EXTERNS:
        sym = ext.split()[1].split(":")[0].upper()
        if f"EXTERN {sym}" not in existing_upper and f"{sym} PROTO" not in existing_upper:
            out_lines.append(ext)

    in_code_segment = False
    active_proc: str | None = None
    has_end = False

    for raw_line in lines:
        code, comment = split_comment(raw_line)
        code = restore_corrupted_directives(code)

        stripped = code.strip()
        lower_stripped = stripped.lower()

        if lower_stripped.startswith(".code"):
            in_code_segment = True
            out_lines.append(f".CODE{comment}")
            continue
        elif lower_stripped.startswith((".data?", ".data", ".const")):
            if active_proc:
                out_lines.append(f"{active_proc} ENDP")
                active_proc = None
            in_code_segment = False
            out_lines.append(f"{stripped.upper()}{comment}")
            continue

        if END_DIRECTIVE_RE.match(code):
            if active_proc:
                out_lines.append(f"{active_proc} ENDP")
                active_proc = None
            has_end = True
            out_lines.append(f"END{comment}")
            break

        proc_start = PROC_START_RE.match(code)
        if proc_start:
            proc_name = proc_start.group(1)
            proc_tail = normalize_hex_tokens(proc_start.group(2))

            if active_proc:
                out_lines.append(f"{active_proc} ENDP")

            if not in_code_segment:
                out_lines.append(".CODE")
                in_code_segment = True

            active_proc = proc_name
            out_lines.append(f"{proc_name} PROC{proc_tail}{comment}")
            continue

        proc_end = PROC_END_RE.match(code)
        if proc_end:
            end_name = proc_end.group(1)
            if active_proc:
                out_lines.append(f"{active_proc} ENDP{comment}")
                active_proc = None
            else:
                out_lines.append(f"; [ORPHAN ENDP REMOVED] {end_name} ENDP{comment}")
            continue

        code = normalize_hex_tokens(code)
        code = sanitize_labels_outside_strings(code, active_proc)
        out_lines.append(f"{code}{comment}")

    if active_proc:
        out_lines.append(f"{active_proc} ENDP")

    if not has_end:
        out_lines.append("END")

    dst_path.write_text("\r\n".join(out_lines) + "\r\n", encoding="utf-8")


def sanitize_inc_file(src_path: Path, dst_path: Path) -> None:
    raw_text = src_path.read_text(encoding="utf-8", errors="replace")
    lines = raw_text.splitlines()
    out_lines = ["IFNDEF RGIE_INC_GUARD", "RGIE_INC_GUARD EQU 1"]

    for raw_line in lines:
        code, comment = split_comment(raw_line)
        code = normalize_hex_tokens(code)
        out_lines.append(f"{code}{comment}")

    out_lines.append("ENDIF ; RGIE_INC_GUARD")
    dst_path.write_text("\r\n".join(out_lines) + "\r\n", encoding="utf-8")


def main() -> None:
    if not BASE_DIR.exists():
        raise FileNotFoundError(f"Missing directory: {BASE_DIR}")

    if STAGE_DIR.exists():
        shutil.rmtree(STAGE_DIR)
    STAGE_DIR.mkdir(parents=True, exist_ok=True)

    inc_src = BASE_DIR / "rgie.inc"
    if inc_src.exists():
        sanitize_inc_file(inc_src, STAGE_DIR / "rgie.inc")

    asm_files = sorted(BASE_DIR.glob("*.asm"))
    for asm_path in asm_files:
        dst = STAGE_DIR / asm_path.name
        if asm_path.name.lower() == "rgie_core.asm":
            shutil.copy2(asm_path, dst)
            print(f"[PRESERVED] {asm_path.name}")
        else:
            sanitize_asm_file(asm_path, dst)
            print(f"[SANITIZED] {asm_path.name}")

    print(f"\nStaged {len(asm_files)} modules cleanly into: {STAGED_DIR}")


if __name__ == "__main__":
    main()