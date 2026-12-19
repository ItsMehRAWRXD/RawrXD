"""Generate CRC-aware negative RAMF fixtures from an untouched baseline."""
from pathlib import Path
import hashlib, struct, sys

POLY = 0xC96C5795D7870F42

def crc64(data):
    crc = 0xffffffffffffffff
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ POLY if crc & 1 else crc >> 1
    return crc ^ 0xffffffffffffffff

def u32(b, o): return struct.unpack_from('<I', b, o)[0]
def u64(b, o): return struct.unpack_from('<Q', b, o)[0]
def put32(b, o, v): struct.pack_into('<I', b, o, v)
def put64(b, o, v): struct.pack_into('<Q', b, o, v)

def sections(b):
    out = {}
    for i in range(u32(b, 6)):
        d = 64 + i * 48
        sid, off, length = u32(b, d), u64(b, d+8), u64(b, d+16)
        out[sid] = (d, off, length)
    return out

def section_crc(b, d, off, length):
    actual = crc64(b[off:off+length])
    stored = u64(b, d+0x20)
    return actual, stored

def reseal_section(b, sid):
    d, off, length = sections(b)[sid]
    put64(b, d+0x20, crc64(b[off:off+length]))

def reseal_file(b):
    total = u64(b, 0x20)
    if total > len(b): raise ValueError('declared file exceeds input')
    put64(b, 0x28, 0)
    put64(b, 0x28, crc64(b[:total]))

def verify_baseline(b):
    b = bytearray(b)
    assert u32(b, 6) == 6
    assert u64(b, 0x20) == len(b)
    for sid, (d, off, length) in sections(b).items():
        actual, stored = section_crc(b, d, off, length)
        print(f'BASELINE_SEC_{sid}_CRC={"PASS" if actual == stored else "FAIL"}')
        assert actual == stored, (sid, hex(actual), hex(stored))
    saved = u64(b, 0x28)
    put64(b, 0x28, 0)
    actual = crc64(b)
    put64(b, 0x28, saved)
    print(f'BASELINE_FILE_CRC={"PASS" if actual == saved else "FAIL"}')
    assert actual == saved

def write_case(base, out, name, mutate, reseal=()):
    b = bytearray(base)
    mutate(b)
    for sid in reseal: reseal_section(b, sid)
    reseal_file(b)
    p = out / f'{name.lower()}.ramf'; p.write_bytes(b)
    print(f'{name}={p} SHA256={hashlib.sha256(b).hexdigest()}')

def main():
    if len(sys.argv) != 3: raise SystemExit('usage: script.py baseline out_dir')
    src, out = Path(sys.argv[1]), Path(sys.argv[2]); base = src.read_bytes(); out.mkdir(parents=True, exist_ok=True)
    verify_baseline(base)
    # 4: keep file size fixed, but make the declared triple count impossible.
    write_case(base, out, 'MR-04', lambda b: put32(b, 0x18, 0xffffffff))
    # 5/6: mutate exact fields in the first 16-byte triple record.
    triple_off = sections(base)[6][1]
    write_case(base, out, 'MR-05', lambda b: put32(b, triple_off, 0xffffffff), (6,))
    write_case(base, out, 'MR-06', lambda b: put32(b, triple_off + 4, 0xff), (6,))
    # 7: make the first triple reference a non-existent provenance record.
    write_case(base, out, 'MR-07', lambda b: put32(b, triple_off + 12, 1), (6,))
    print('BASELINE_SHA256='+hashlib.sha256(base).hexdigest())

if __name__ == '__main__': main()
