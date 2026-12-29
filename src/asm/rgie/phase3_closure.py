import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

RGIE_DIR = Path(r"F:\rawrxd\src\asm\rgie")
RAMF_DLL = Path(r"F:\rawrxd\ramf_build\ramf_proto.dll")
INC_FILE = RGIE_DIR / "rgie.inc"
TYPES_FILE = RGIE_DIR / "rgie_types.inc"
EXPORTS_FILE = RGIE_DIR / "rgie_exports.inc"
PROBE_ASM = RGIE_DIR / "rgie_layout_probe.asm"

def audit_dll_exports():
    """RG-00: Reconcile 37 vs 38 export count discrepancy via dumpbin."""
    if not RAMF_DLL.exists():
        return {"status": "SKIPPED", "reason": f"{RAMF_DLL} not found"}
    res = subprocess.run(
        ["dumpbin", "/exports", str(RAMF_DLL)],
        capture_output=True, text=True
    )
    exports = []
    in_table = False
    for line in res.stdout.splitlines():
        if "ordinal hint RVA" in line:
            in_table = True
            continue
        if in_table:
            if not line.strip():
                if exports:
                    break
                continue
            parts = line.split()
            if len(parts) >= 4 and parts[0].isdigit():
                exports.append(parts[3])
    has_dllmain = any("DllMain" in e for e in exports)
    return {
        "dll_path": str(RAMF_DLL),
        "actual_export_count": len(exports),
        "dllmain_in_export_table": has_dllmain,
        "reconciliation_note": (
            "DllMain is the PE AddressOfEntryPoint, not an EAT export; "
            "19 Genesis + 15 Curriculum + 3 RAMF = 37 exports."
            if not has_dllmain and len(exports) == 37
            else f"Count={len(exports)}, DllMainExported={has_dllmain}"
        ),
        "exports": exports,
    }

def split_rgie_headers():
    """RG-01..RG-04: Split rgie.inc, deduplicate symbols, convert EXTERN -> EXTERNDEF."""
    if not INC_FILE.exists():
        raise FileNotFoundError(f"Missing {INC_FILE}")

    raw_lines = INC_FILE.read_text(encoding="utf-8", errors="replace").splitlines()
    seen_equ = set()
    seen_ext = set()
    struct_names = []

    types_out = [
        "; RG-01: Shared types, constants, and structures",
        "IFNDEF RGIE_TYPES_INC",
        "RGIE_TYPES_INC EQU 1",
        ""
    ]
    exports_out = [
        "; RG-02: Deduplicated EXTERNDEF declarations",
        "IFNDEF RGIE_EXPORTS_INC",
        "RGIE_EXPORTS_INC EQU 1",
        ""
    ]

    ext_pat = re.compile(r"^\s*(?:EXTERN|EXTERNDEF)\s+([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s*:\s*(\S+)", re.I)
    equ_pat = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+(?:EQU|=)\s+(.+)$", re.I)
    struct_pat = re.compile(r"^\s*([A-Za-z_@$?][A-Za-z0-9_@$?]*)\s+STRUCT\b", re.I)

    for line in raw_lines:
        s = line.strip()
        if not s or s.startswith(";"):
            continue
        if re.match(r"^(?:IFNDEF|IFDEF|ENDIF)\s+RGIE_INC\b", s, re.I):
            continue

        m_ext = ext_pat.match(s)
        if m_ext:
            sym, typ = m_ext.group(1), m_ext.group(2)
            key = sym.lower()
            if key not in seen_ext:
                seen_ext.add(key)
                exports_out.append(f"EXTERNDEF {sym}:{typ}")
            continue

        m_equ = equ_pat.match(s)
        if m_equ:
            sym = m_equ.group(1)
            key = sym.lower()
            if key in seen_equ:
                continue
            seen_equ.add(key)
            types_out.append(line)
            continue

        m_st = struct_pat.match(s)
        if m_st:
            struct_names.append(m_st.group(1))

        types_out.append(line)

    types_out.extend(["", "ENDIF ; RGIE_TYPES_INC"])
    exports_out.extend(["", "ENDIF ; RGIE_EXPORTS_INC"])

    TYPES_FILE.write_text("\n".join(types_out) + "\n", encoding="utf-8")
    EXPORTS_FILE.write_text("\n".join(exports_out) + "\n", encoding="utf-8")
    return struct_names

def generate_layout_probe(struct_names):
    """RG-05: Emit MASM64 procedure exporting SIZEOF for shared structures."""
    lines = [
        "OPTION CASEMAP:NONE",
        "include rgie_types.inc",
        "",
        ".CODE",
        "PUBLIC RgieGetStructSize",
        "; RCX = struct index -> RAX = SIZEOF struct (or 0 if invalid)",
        "RgieGetStructSize PROC",
    ]
    for idx, name in enumerate(struct_names):
        lines.extend([
            f"    cmp rcx, {idx}",
            f"    jne @F",
            f"    mov rax, SIZEOF {name}",
            f"    ret",
            f"@@:"
        ])
    lines.extend([
        "    xor eax, eax",
        "    ret",
        "RgieGetStructSize ENDP",
        "END"
    ])
    PROBE_ASM.write_text("\n".join(lines) + "\n", encoding="utf-8")

def normalize_modules():
    """Ensure all 35 RGIE modules include split headers and end cleanly with END."""
    patched = 0
    for asm in sorted(RGIE_DIR.glob("*.asm")):
        if asm.name.lower() in {"rgie_core.asm", "rgie_layout_probe.asm"}:
            continue
        text = asm.read_text(encoding="utf-8", errors="replace")
        text = re.sub(
            r"(?im)^\s*include\s+rgie\.inc\s*$",
            "include rgie_types.inc\ninclude rgie_exports.inc",
            text
        )
        lines = [l.rstrip() for l in text.splitlines()]
        while lines and not lines[-1]:
            lines.pop()
        if not lines or lines[-1].strip().upper() != "END":
            lines.append("END")
        asm.write_text("\n".join(lines) + "\n", encoding="utf-8")
        patched += 1
    return patched

if __name__ == "__main__":
    export_report = audit_dll_exports()
    structs = split_rgie_headers()
    generate_layout_probe(structs)
    patched_count = normalize_modules()
    summary = {
        "export_audit": export_report,
        "detected_structs": structs,
        "patched_asm_files": patched_count,
    }
    Path(RGIE_DIR / "phase3_reconcile_report.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8"
    )
    print(json.dumps(summary, indent=2))