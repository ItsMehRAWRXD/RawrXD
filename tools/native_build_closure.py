#!/usr/bin/env python3
"""Deterministic native-build closure diagnostics (stdlib only).

This tool classifies linker failures and validates an explicit target/source
manifest. It never edits CMake, guesses a translation unit, or declares a
build successful.
"""
from __future__ import annotations

import argparse
import json
import re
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


def parse_link_log(text: str) -> list[dict[str, str]]:
    """Extract unique unresolved symbols while preserving first-seen order."""
    found: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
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
        key = (item["code"], item["symbol"])
        if key not in seen:
            seen.add(key)
            found.append(item)
    return found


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
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        result = validate_manifest(args.root.resolve(), manifest)
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["pass"] else 1
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"native-build-closure: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
