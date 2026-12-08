#!/usr/bin/env python3
"""Deterministic native-build closure diagnostics (Python standard library only).

Reports linker failures, validates explicit target/source manifests, and
inventories literal source entries in add_library/add_executable commands.
It does not expand CMake variables or infer symbol ownership.
"""
from __future__ import annotations

import argparse
import json
import re
import shlex
import sys
from pathlib import Path

MSVC_UNRESOLVED = re.compile(
    r"(?P<code>LNK2001|LNK2019):\s+(?:unresolved external symbol\s+)?"
    r"(?P<symbol>[^\s,]+)(?:,\s*referenced in function\s+(?P<function>[^\r\n]+))?",
    re.IGNORECASE,
)
GNU_UNDEFINED = re.compile(
    r"undefined reference to\s+[`'](?P<symbol>[^'`]+)[`']",
    re.IGNORECASE,
)
CMAKE_COMMAND = re.compile(r"\b(add_library|add_executable)\s*\(", re.IGNORECASE)
SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm", ".s", ".asm"}


def parse_link_log(text: str) -> list[dict[str, str]]:
    """Extract unique unresolved symbols while preserving first-seen order."""
    found: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in text.splitlines():
        match = MSVC_UNRESOLVED.search(line)
        if match:
            item = {
                "code": match.group("code").upper(),
                "symbol": match.group("symbol"),
                "context": (match.group("function") or "").strip(),
                "line": line.strip(),
            }
        else:
            match = GNU_UNDEFINED.search(line)
            if not match:
                continue
            item = {
                "code": "UNDEFINED_REFERENCE",
                "symbol": match.group("symbol"),
                "context": "",
                "line": line.strip(),
            }
        # One entry per unresolved symbol: MSVC reports the same symbol as both
        # LNK2001 and LNK2019; the first-seen diagnostic is kept.
        key = item["symbol"]
        if key not in seen:
            seen.add(key)
            found.append(item)
    return found


def _cmake_commands(text: str):
    """Yield (command, argument_text) for balanced CMake command calls."""
    i = 0
    while True:
        match = CMAKE_COMMAND.search(text, i)
        if not match:
            return
        start = match.end()
        depth = 1
        quoted = False
        escaped = False
        j = start
        while j < len(text) and depth:
            ch = text[j]
            if escaped:
                escaped = False
            elif ch == "\\" and quoted:
                escaped = True
            elif ch == '"':
                quoted = not quoted
            elif not quoted and ch == "(":
                depth += 1
            elif not quoted and ch == ")":
                depth -= 1
            j += 1
        if depth:
            # Malformed/unclosed command: stop rather than inventing a boundary.
            return
        yield match.group(1).lower(), text[start:j - 1]
        i = j


def _strip_cmake_comments(text: str) -> str:
    """Remove line comments outside quoted strings; preserve quoted # chars."""
    out = []
    quoted = False
    escaped = False
    i = 0
    while i < len(text):
        ch = text[i]
        if escaped:
            out.append(ch)
            escaped = False
        elif ch == "\\" and quoted:
            out.append(ch)
            escaped = True
        elif ch == '"':
            quoted = not quoted
            out.append(ch)
        elif ch == "#" and not quoted:
            end = text.find("\n", i)
            if end < 0:
                break
            out.append("\n")
            i = end
        else:
            out.append(ch)
        i += 1
    return "".join(out)


def audit_cmake_targets(paths: list[Path]) -> dict:
    """Inventory literal source arguments and repeated direct target membership.

    CMake variable expansions, generator expressions, glob results, and
    conditional evaluation are intentionally not expanded. They are surfaced
    as dynamic arguments so the report cannot masquerade as a full CMake model.
    """
    targets = []
    dynamic = []
    for path in paths:
        raw = path.read_text(encoding="utf-8", errors="replace")
        text = _strip_cmake_comments(raw)
        for command, body in _cmake_commands(text):
            try:
                tokens = shlex.split(body, posix=True, comments=False)
            except ValueError as exc:
                dynamic.append({"cmake_file": str(path), "reason": "tokenization_error", "detail": str(exc)})
                continue
            if not tokens:
                continue
            target_name = tokens[0]
            source_tokens = []
            for token in tokens[1:]:
                suffix = Path(token).suffix.lower()
                if suffix in SOURCE_SUFFIXES and "$<" not in token and "${" not in token:
                    source_tokens.append(token.replace("\\", "/"))
                elif "${" in token or "$<" in token or token.upper() in {
                    "STATIC", "SHARED", "MODULE", "OBJECT", "INTERFACE",
                    "EXCLUDE_FROM_ALL", "WIN32", "MACOSX_BUNDLE",
                }:
                    if "${" in token or "$<" in token:
                        dynamic.append({
                            "cmake_file": str(path),
                            "target": target_name,
                            "argument": token,
                            "reason": "unevaluated_cmake_expression",
                        })
            targets.append({
                "cmake_file": str(path),
                "command": command,
                "target": target_name,
                "literal_sources": sorted(set(source_tokens)),
            })

    owners: dict[str, list[dict[str, str]]] = {}
    for target in targets:
        for source in target["literal_sources"]:
            owners.setdefault(source, []).append({
                "target": target["target"],
                "cmake_file": target["cmake_file"],
            })
    repeated = {
        source: entries for source, entries in sorted(owners.items())
        if len({(x["target"], x["cmake_file"]) for x in entries}) > 1
    }
    return {
        "schema": "rawrxd.cmake-target-source-inventory.v1",
        "targets": targets,
        "repeated_direct_source_membership": repeated,
        "unevaluated_arguments": dynamic,
        "scope": "literal add_library/add_executable arguments only; not a full CMake configure/evaluation",
        "pass": not dynamic and not repeated,
    }


def validate_manifest(root: Path, manifest: dict) -> dict:
    """Check required source paths and optional CMake registration evidence."""
    targets = manifest.get("targets")
    if not isinstance(targets, dict):
        raise ValueError("manifest must contain an object named 'targets'")
    results = []
    for target, spec in sorted(targets.items()):
        if not isinstance(spec, dict):
            raise ValueError(f"target {target!r} must map to an object")
        required = spec.get("required_sources", [])
        if not isinstance(required, list) or not all(isinstance(x, str) for x in required):
            raise ValueError(f"{target}: required_sources must be a string array")
        missing = [p for p in required if not (root / p).is_file()]
        cmake_files = spec.get("cmake_files", ["CMakeLists.txt"])
        if not isinstance(cmake_files, list) or not all(isinstance(x, str) for x in cmake_files):
            raise ValueError(f"{target}: cmake_files must be a string array")
        absent_cmake = [p for p in cmake_files if not (root / p).is_file()]
        registration = []
        for source in required:
            registered = any(
                (root / cmake).is_file() and source.replace("\\", "/") in
                (root / cmake).read_text(encoding="utf-8", errors="replace").replace("\\", "/")
                for cmake in cmake_files
            )
            registration.append({"source": source, "registered": registered})
        results.append({
            "target": target,
            "missing_sources": missing,
            "missing_cmake_files": absent_cmake,
            "registration": registration,
            "pass": not missing and not absent_cmake and all(x["registered"] for x in registration),
        })
    return {
        "schema": "rawrxd.native-build-closure.v1",
        "targets": results,
        "pass": all(x["pass"] for x in results),
        "policy": "diagnostic-only; no build or runtime certification implied",
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    log_parser = sub.add_parser("link-log", help="extract unresolved symbols from a linker log")
    log_parser.add_argument("log", type=Path)
    manifest_parser = sub.add_parser("manifest", help="validate required source membership")
    manifest_parser.add_argument("manifest", type=Path)
    manifest_parser.add_argument("--root", type=Path, default=Path.cwd())
    cmake_parser = sub.add_parser("cmake-targets", help="inventory literal target source membership")
    cmake_parser.add_argument("cmake", nargs="+", type=Path)
    args = parser.parse_args(argv)

    try:
        if args.command == "link-log":
            result = {
                "schema": "rawrxd.linker-diagnostics.v1",
                "unresolved": parse_link_log(args.log.read_text(encoding="utf-8", errors="replace")),
                "policy": "diagnostic-only; unresolved symbols require source-level ownership review",
            }
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if not result["unresolved"] else 1
        if args.command == "cmake-targets":
            result = audit_cmake_targets(args.cmake)
            print(json.dumps(result, indent=2, sort_keys=True))
            return 0 if result["pass"] else 1
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        result = validate_manifest(args.root.resolve(), manifest)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["pass"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"native-build-closure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
