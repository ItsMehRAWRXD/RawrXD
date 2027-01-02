#!/usr/bin/env python3
"""Plain-English lookup CLI for the RawrXD / Genesis wiki glossary.

Usage:
    python lookup.py freeze
    python lookup.py AV
    python lookup.py "commit"
    python lookup.py --scan "The kernel committed an AV on context page 2"
    python lookup.py --list A

Reads glossary.json in the same folder. Never modifies any files.
"""
from __future__ import annotations

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent
DATA_PATH = HERE / "glossary.json"


def load():
    if not DATA_PATH.exists():
        print("glossary.json not found. Run: python tools/build_wiki_index.py")
        sys.exit(2)
    return json.loads(DATA_PATH.read_text(encoding="utf-8"))


def show_entry(e: dict, matched_key: str | None = None) -> None:
    prefix = f"  (matched alias: {matched_key})" if matched_key and matched_key.lower() != e["term"].lower() else ""
    print(f"\n=== {e['term']}{prefix} ===")
    if e.get("aliases"):
        print(f"  Aliases     : {e['aliases']}")
    if e.get("casual"):
        print(f"  CASUAL      : {e['casual']}")
    if e.get("programming"):
        print(f"  PROGRAMMING : {e['programming']}")
    if e.get("re"):
        print(f"  RE / LOW-LVL: {e['re']}")
    if e.get("example"):
        print(f"  Example     : {e['example']}")
    print(f"  Wiki page   : docs/wiki/{e['page']}")


def query(data: dict, word: str) -> int:
    key = word.strip().lower().strip("`")
    by = data["by_alias"]
    if key in by:
        matches = by[key]
        print(f"Found {len(matches)} wiki meaning card(s) for {word!r}:")
        seen = set()
        for e in matches:
            # Prefer structured cards (with casual/programming/re buckets) over slang bullets on tie
            rank = 0 if not e.get("is_slang_bullet") else 1
            seen.add((e["term"], e["page"], rank))
        ordered = sorted(matches, key=lambda e: (1 if e.get("is_slang_bullet") else 0))
        shown = set()
        for e in ordered:
            sig = (e["term"].lower(), e["page"])
            if sig in shown:
                continue
            shown.add(sig)
            show_entry(e, key)
            # Stop after 6 distinct pages to keep output readable
            if len(shown) >= 6:
                break
        return 0

    # Try substring keys FIRST before scanning full_text
    partial = [k for k in sorted(by) if key in k or (k in key and len(k) >= 3)]
    partial = partial[:12]
    if partial:
        # Show full cards for the top 3 most specific matching keys so user gets answers immediately
        print(f"Related keys for {word!r}: {', '.join(partial[:12])}\n")
        shown_keys = partial[:3]
        for pk in shown_keys:
            query(data, pk)
        return 0

    # Fallback: full_text substring search across all entries
    seen_terms = set()
    ft_hits = []
    for e in data["terms"].values():
        if key in e.get("full_text", "").lower() and e["term"].lower() not in seen_terms:
            seen_terms.add(e["term"].lower())
            ft_hits.append(e)
    if ft_hits:
        print(f"No exact alias for {word!r}; found {len(ft_hits)} wiki section(s) mentioning it (showing top 4):")
        for e in ft_hits[:4]:
            show_entry(e)
        return 0
    partial = [k for k in sorted(by) if key in k or k in key and len(k) >= 3]
    partial = partial[:12]
    if partial:
        print(f"No exact card for {word!r}. Related keys ({len(partial)}):")
        for k in partial:
            print(f"  - {k}  (page: {by[k][0]['page']})")
        return 0

    print(f"No glossary card found for {word!r}. Try partial words like 'gate', 'context', 'commit', 'page', 'token', 'kernel', 'freeze'.")
    return 1


def scan_line(data: dict, text: str) -> int:
    tokens = set(re.findall(r"[A-Za-z][A-Za-z0-9_.-]{0,40}", text.lower()))
    by = data["by_alias"]
    hits = sorted(t for t in tokens if t in by)
    if not hits:
        print("No indexed terms found in that text.")
        return 1
    print(f"Terms found in text ({len(hits)}):")
    for t in hits:
        e = by[t][0]
        # Print compact one-liner per bucket so a whole sentence fits on screen
        print(f"\n[{t}] (wiki: {e['page']})")
        if e.get("casual"):
            print(f"  casual: {e['casual'][:180]}")
        if e.get("programming"):
            print(f"  prog  : {e['programming'][:220]}")
        if e.get("re"):
            print(f"  RE    : {e['re'][:220]}")
    return 0


def main() -> None:
    args = sys.argv[1:]
    data = load()
    if not args or args[0] in ("-h", "--help"):
        print(__doc__)
        return
    if args[0] == "--scan":
        if len(args) < 2:
            print("Usage: python lookup.py --scan \"<text>\"")
            sys.exit(2)
        sys.exit(scan_line(data, " ".join(args[1:])))
    if args[0] == "--list":
        letter = args[1].lower() if len(args) > 1 else "a"
        keys = [k for k in sorted(data["by_alias"]) if k.startswith(letter)]
        for k in keys:
            print(f"  {k}  ({len(data['by_alias'][k])} card(s))")
        print(f"Total: {len(keys)} keys starting with '{letter}'")
        return
    # Allow querying multi-word phrase without quotes as fallback: join all args
    q = " ".join(args)
    rc = query(data, q)
    if rc != 0 and q != args[0]:
        rc = query(data, args[0])
    sys.exit(rc)


if __name__ == "__main__":
    main()
