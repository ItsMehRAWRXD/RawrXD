#!/usr/bin/env python3
"""
KartGib scaffold generator.

Generates header + implementation scaffolding for declared subsystems so the
backlog is mechanical rather than hand-written, and tracks implementation
status HONESTLY:

    IMPLEMENTED  - no scaffold markers left; real logic
    SCAFFOLDED   - compiles, but the body is a marked stub
    MISSING      - declared in the spec, not present on disk

The distinction matters. A generator that emits stubs and then reports the
subsystem as "done" is worse than no generator at all, because it turns a
gate into a rubber stamp. Here the status is derived from the source, and
`--status` is the thing the certification gate reads.

Usage:
    python tools/scaffold.py generate     # write scaffolding for missing subsystems
    python tools/scaffold.py status       # report implementation status
    python tools/scaffold.py check        # exit 1 if anything is missing or stubbed
    python tools/scaffold.py --area mech  # limit to one area
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SRC_ROOT = PROJECT_ROOT / "src"
MANIFEST_PATH = SRC_ROOT / ".scaffold_manifest.json"

# The marker that identifies an unimplemented body. Status is derived by
# counting these in the generated source, not by trusting a cached flag.
SCAFFOLD_MARKER = "TODO(impl)"

# Directories that are part of the project but not scaffold-managed.
IGNORED_AREAS = {"core", "track", "gameplay", "renderer", "platform"}


# ---------------------------------------------------------------------------
# Spec types
# ---------------------------------------------------------------------------


@dataclass
class Param:
    name: str
    type: str
    default: Optional[str] = None
    doc: str = ""


@dataclass
class Method:
    name: str
    returns: str = "void"
    params: List[Param] = field(default_factory=list)
    doc: str = ""
    const: bool = False
    static: bool = False
    # A real body. When present the method is generated as IMPLEMENTED.
    impl: Optional[str] = None


@dataclass
class Field:
    name: str
    type: str
    default: Optional[str] = None
    doc: str = ""
    public: bool = True


@dataclass
class Subsystem:
    name: str
    area: str
    kind: str = "class"          # class | struct | enum
    doc: str = ""
    fields: List[Field] = field(default_factory=list)
    methods: List[Method] = field(default_factory=list)
    headers: List[str] = field(default_factory=list)
    base: Optional[str] = None
    enums: List[Dict] = field(default_factory=list)
    # Systems with no logic at all (pure data) need no .cpp.
    header_only: bool = False
    # Extra project headers this subsystem needs beyond the inferred ones.
    extra_includes: List[str] = field(default_factory=list)
    # Forward declarations, for types that would otherwise be circular.
    forward_decls: List[str] = field(default_factory=list)

    @property
    def header_rel(self) -> str:
        return f"{self.area}/{self.name}.hpp"

    @property
    def source_rel(self) -> str:
        return f"{self.area}/{self.name}.cpp"


# ---------------------------------------------------------------------------
# Emission
# ---------------------------------------------------------------------------


def guard_name(rel: str) -> str:
    return "KARTGIB_" + re.sub(r"[^A-Za-z0-9]", "_", rel).upper() + "_"


def doc_lines(text: str, indent: str = "") -> List[str]:
    """Emit a doc string as one comment line per source line.

    A doc containing a newline must not be emitted as a single `// ...`
    line: only the first line would be commented and the rest would be
    parsed as code.
    """
    if not text:
        return []
    out = []
    for line in text.splitlines():
        out.append(f"{indent}// {line}" if line else f"{indent}//")
    return out


# Types that imply a standard library header. A generated header that uses
# std::vector must include <vector>; otherwise it only compiles if some
# other header happened to include it first, which breaks self-containment.
_TYPE_INCLUDES = [
    ("std::vector", "<vector>"),
    ("std::string", "<string>"),
    ("std::map", "<map>"),
    ("std::unordered_map", "<unordered_map>"),
    ("std::pair", "<utility>"),
    ("std::shared_ptr", "<memory>"),
    ("std::unique_ptr", "<memory>"),
    ("uint32_t", "<cstdint>"),
    ("uint64_t", "<cstdint>"),
    ("int32_t", "<cstdint>"),
    ("int64_t", "<cstdint>"),
    ("uint16_t", "<cstdint>"),
    ("uint8_t", "<cstdint>"),
]


# Types that live in the project's shared headers rather than in a
# generated one. A generated header that uses Vec3 must include
# core/kmath.hpp; otherwise it only compiles if some other header
# happened to pull it in first.
CORE_TYPE_HEADERS = {
    "Vec2": "core/kmath.hpp",
    "Vec3": "core/kmath.hpp",
    "Vec4": "core/kmath.hpp",
    "Mat3": "core/kmath.hpp",
    "Mat4": "core/kmath.hpp",
    "Quat": "core/kmath.hpp",
    "AABB": "core/kmath.hpp",
    "Sphere": "core/kmath.hpp",
    "Ray": "core/kmath.hpp",
    "Plane": "core/kmath.hpp",
    "Color": "core/kmath.hpp",
    "Key": "core/keys.h",
    "MouseButton": "core/keys.h",
    "KartState": "track/track_data.h",
    "KartPhysicsConfig": "track/track_data.h",
    "TrackGraph": "track/track_data.h",
    "TrackSegment": "track/track_data.h",
    "RespawnAnchor": "track/track_data.h",
    "TrackQuerySystem": "track/track_data.h",
    "RaceState": "track/track_data.h",
}


def build_local_type_registry(specs: List[Subsystem]) -> Dict[str, tuple]:
    """Map every locally declared type name to (header, kind).

    A generated header that uses a project-local type must include that
    type's header, otherwise it only compiles if something else included it
    first. Deriving the mapping from the spec means a cross-reference can
    never drift away from the file that is actually generated.

    The kind is recorded because a forward declaration has to use the same
    class-key as the definition: `class X;` and `struct X;` are different
    types in C++.
    """
    registry: Dict[str, tuple] = {}
    for spec in specs:
        registry.setdefault(spec.name, (spec.header_rel, spec.kind))
    for name, header in CORE_TYPE_HEADERS.items():
        registry.setdefault(name, (header, "class"))
    return registry


def _is_reference_param(type_text: str) -> bool:
    """True if the parameter is passed by reference or pointer."""
    return "&" in type_text or "*" in type_text


def resolve_local_types(spec: Subsystem, registry: Dict[str, tuple]) -> tuple:
    """Split the local types this spec references into includes and forward decls.

    A type used as a field or as a return value needs its full definition, so
    it gets an include. A type used only as a by-reference parameter can be
    forward declared, which is what breaks the include cycle between a base
    class and the carrier that drives it.
    """
    includes: List[str] = []
    forwards: List[str] = []

    def consider(type_text: str, need_full: bool):
        if not type_text:
            return
        for name, (header, kind) in registry.items():
            if name == spec.name:
                continue
            # The type may appear bare, namespace-qualified, or nested inside
            # a template argument such as std::vector<WeaponPart>.
            if not re.search(rf"\b{re.escape(name)}\b", type_text):
                continue
            if need_full:
                if header not in includes:
                    includes.append(header)
            else:
                decl = f"class {name};" if kind == "class" else f"struct {name};"
                if decl not in forwards:
                    forwards.append(decl)

    for f in spec.fields:
        consider(f.type, True)
    for m in spec.methods:
        consider(m.returns, True)
        for p in m.params:
            consider(p.type, not _is_reference_param(p.type))

    return includes, forwards


def infer_includes(spec: Subsystem) -> List[str]:
    """Work out which standard headers this subsystem needs."""
    blob = " ".join(
        [spec.name, spec.doc]
        + [f"{f.type} {f.name} {f.default or ''}" for f in spec.fields]
        + [f"{m.returns} {m.name} " + " ".join(f"{p.type} {p.name}" for p in m.params) for m in spec.methods]
    )
    needed: List[str] = []
    for token, header in _TYPE_INCLUDES:
        if token in blob and header not in needed:
            needed.append(header)
    return needed


def emit_header(spec: Subsystem, registry: Dict[str, str]) -> str:
    guard = guard_name(spec.header_rel)
    local_includes, local_forwards = resolve_local_types(spec, registry)

    out: List[str] = []
    out.append(f"// {spec.header_rel}")
    out.append("//")
    out.extend(doc_lines(spec.doc))
    out.append("//")
    out.append("// GENERATED SCAFFOLD. The structure is real; the bodies marked")
    out.append(f"// {SCAFFOLD_MARKER} are not. See tools/scaffold.py --status.")
    out.append("")
    out.append("#pragma once")
    out.append("")

    all_project_includes: List[str] = []
    for h in spec.headers + spec.extra_includes + local_includes:
        if h not in all_project_includes:
            all_project_includes.append(h)

    for h in infer_includes(spec):
        out.append(f"#include {h}")
    if spec.kind == "enum" and "<cstdint>" not in infer_includes(spec):
        # An enum is declared over a fixed underlying type, so it always needs
        # <cstdint>. The inference pass cannot see it because the underlying
        # type is implied by the declaration rather than written out.
        out.append("#include <cstdint>")
    for h in all_project_includes:
        out.append(f'#include "{h}"')
    if infer_includes(spec) or spec.kind == "enum" or all_project_includes:
        out.append("")

    out.append("namespace kartgib {")
    out.append("")

    for fd in spec.forward_decls + local_forwards:
        if fd not in out:
            out.append(fd)
    if spec.forward_decls or local_forwards:
        out.append("")

    if spec.kind == "enum":
        out.append(f"enum class {spec.name} : uint32_t {{")
        for e in spec.enums:
            # Two spellings are supported: a list of values, or a single
            # entry naming a group of values.
            if "values" in e:
                for v in e["values"]:
                    out.append(f"    {v['name']} = {v.get('value', 0)}," +
                               (f"  // {v['doc']}" if v.get("doc") else ""))
            else:
                out.append(f"    {e['name']} = {e.get('value', 0)}," +
                           (f"  // {e['doc']}" if e.get("doc") else ""))
        out.append("};")
        out.append("")
        out.append("} // namespace kartgib")
        return "\n".join(out) + "\n"

    # class or struct
    out.append(f"class {spec.name}" + (f" : public {spec.base}" if spec.base else "") + " {")
    out.append("public:")

    if spec.enums:
        for e in spec.enums:
            out.append(f"    enum {e.get('name', 'Values')} : uint32_t {{")
            for v in e.get("values", []):
                out.append(f"        {v['name']} = {v.get('value', 0)}," + (f"  // {v['doc']}" if v.get("doc") else ""))
            out.append("    };")
            out.append("")

    out.extend(doc_lines(spec.doc, "    "))
    if spec.doc:
        out.append("")

    for f in spec.fields:
        if not f.public:
            out.append("private:")
        doc = f"  // {f.doc}" if f.doc else ""
        default = f" = {f.default}" if f.default is not None else ""
        out.append(f"    {f.type} {f.name}{default};{doc}")
        if not f.public:
            out.append("public:")

    if spec.fields and spec.methods:
        out.append("")

    for m in spec.methods:
        sig_params = ", ".join(
            f"{p.type} {p.name}" + (f" = {p.default}" if p.default is not None else "")
            for p in m.params
        )
        static = "static " if m.static else ""
        const = " const" if m.const else ""
        doc = f"  // {m.doc}" if m.doc else ""
        out.append(f"    {static}{m.returns} {m.name}({sig_params}){const};{doc}")

    out.append("};")
    out.append("")
    out.append("} // namespace kartgib")
    return "\n".join(out) + "\n"


def emit_source(spec: Subsystem) -> str:
    out: List[str] = []
    out.append(f"// {spec.source_rel}")
    out.append("//")
    out.append("// GENERATED SCAFFOLD. Bodies marked")
    out.append(f"// {SCAFFOLD_MARKER} are placeholders and must be implemented.")
    out.append("")
    out.append(f'#include "{spec.header_rel}"')
    out.append("")
    out.append("namespace kartgib {")
    out.append("")

    for m in spec.methods:
        sig_params = ", ".join(
            f"{p.type} {p.name}" + (f" = {p.default}" if p.default is not None else "")
            for p in m.params
        )
        static = "static " if m.static else ""
        const = " const" if m.const else ""
        out.append(f"{static}{m.returns} {spec.name}::{m.name}({sig_params}){const} {{")

        if m.impl:
            for line in m.impl.strip("\n").splitlines():
                out.append(f"    {line}")
        else:
            out.append(f"    // {SCAFFOLD_MARKER}: {m.name}")
            if m.returns == "void":
                out.append("    (void)0;")
            elif m.returns == "bool":
                out.append("    return false;")
            elif m.returns in ("float", "double"):
                out.append("    return 0.0f;")
            elif m.returns in ("uint32_t", "uint64_t", "int", "size_t"):
                out.append("    return 0;")
            else:
                out.append(f"    return {m.returns}{{}};")
        out.append("}")
        out.append("")

    out.append("} // namespace kartgib")
    return "\n".join(out) + "\n"


# ---------------------------------------------------------------------------
# Status
# ---------------------------------------------------------------------------


def scan_status(specs: List[Subsystem]) -> List[Dict]:
    results: List[Dict] = []
    for spec in specs:
        header = SRC_ROOT / spec.header_rel
        source = SRC_ROOT / spec.source_rel

        entry = {
            "area": spec.area,
            "name": spec.name,
            "header": spec.header_rel,
            "source": None if spec.header_only else spec.source_rel,
            "state": "MISSING",
            "stubs": 0,
        }

        if not header.exists():
            results.append(entry)
            continue

        if spec.header_only or not source.exists():
            entry["state"] = "IMPLEMENTED" if spec.header_only else "SCAFFOLDED"
            if not spec.header_only:
                entry["stubs"] = len(spec.methods)
            results.append(entry)
            continue

        text = source.read_text(encoding="utf-8")
        stubs = text.count(SCAFFOLD_MARKER)
        entry["stubs"] = stubs
        entry["state"] = "IMPLEMENTED" if stubs == 0 else "SCAFFOLDED"
        results.append(entry)

    return results


def write_manifest(specs: List[Subsystem]) -> None:
    manifest = {
        "version": 1,
        "subsystems": [
            {
                "area": s.area,
                "name": s.name,
                "header": s.header_rel,
                "source": None if s.header_only else s.source_rel,
                "methods": len(s.methods),
            }
            for s in specs
        ],
    }
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------


def main() -> int:
    parser = argparse.ArgumentParser(description="KartGib scaffold generator")
    parser.add_argument("command", choices=["generate", "status", "check"])
    parser.add_argument("--area", default=None, help="limit to one area")
    parser.add_argument("--force", action="store_true", help="overwrite existing files")
    args = parser.parse_args()

    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from subsystems import SUBSYSTEMS  # noqa: E402

    specs = SUBSYSTEMS
    if args.area:
        specs = [s for s in specs if s.area == args.area]

    if args.command == "generate":
        registry = build_local_type_registry(specs)
        written = 0
        skipped = 0
        for spec in specs:
            header = SRC_ROOT / spec.header_rel
            source = SRC_ROOT / spec.source_rel

            if header.exists() and not args.force:
                skipped += 1
                continue

            header.parent.mkdir(parents=True, exist_ok=True)
            header.write_text(emit_header(spec, registry), encoding="utf-8")
            written += 1

            if not spec.header_only:
                source.parent.mkdir(parents=True, exist_ok=True)
                source.write_text(emit_source(spec), encoding="utf-8")
                written += 1

        write_manifest(specs)
        print(f"generated {written} file(s), skipped {skipped} existing")
        return 0

    results = scan_status(specs)

    by_state: Dict[str, List[Dict]] = {}
    for r in results:
        by_state.setdefault(r["state"], []).append(r)

    for state in ("MISSING", "SCAFFOLDED", "IMPLEMENTED"):
        entries = by_state.get(state, [])
        if not entries:
            continue
        print(f"\n{state} ({len(entries)})")
        for e in entries:
            extra = f" ({e['stubs']} stub(s))" if e["stubs"] else ""
            print(f"  {e['area']}/{e['name']}{extra}")

    total = len(results)
    stubbed = len(by_state.get("SCAFFOLDED", []))
    missing = len(by_state.get("MISSING", []))
    impl = len(by_state.get("IMPLEMENTED", []))

    print()
    print(f"total={total}  implemented={impl}  scaffolded={stubbed}  missing={missing}")

    if args.command == "check":
        return 1 if (stubbed or missing) else 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
