"""Check local package integrity only. Never grants production certification."""
import hashlib,json,sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
try:
    entries=json.loads((root/'SHA256_MANIFEST.json').read_text())
    if not isinstance(entries,dict) or not entries: raise ValueError('empty manifest')
    required={'README.md','MILESTONES.tsv','EXECUTION_LEDGER.ini','local/CTEST_RECEIPT.txt','local/SANITIZER_RECEIPT.txt','evidence/learned.y4m','evidence/cold.gfl','native/genesis_fg_sequence.asm','src/genesis_fg6.cpp','tests/test.cpp'}
    if not required.issubset(entries): raise ValueError('missing required entries')
    for rel,expected in entries.items():
        p=root/rel
        if not p.resolve().is_relative_to(root) or not p.is_file() or p.is_symlink(): raise ValueError(rel)
        if hashlib.sha256(p.read_bytes()).hexdigest()!=expected: raise ValueError('digest mismatch: '+rel)
    print(f'LOCAL_MANIFEST=PASS; FILES={len(entries)}; PROMOTE=0; RELEASE=HELD')
except (OSError,ValueError,TypeError,AttributeError) as exc:
    print(f'LOCAL_MANIFEST=FAIL; {exc}; PROMOTE=0; RELEASE=HELD',file=sys.stderr);sys.exit(1)
