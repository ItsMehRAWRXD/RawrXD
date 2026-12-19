from pathlib import Path
import hashlib, sys

src, out = Path(sys.argv[1]), Path(sys.argv[2])
base = src.read_bytes(); out.mkdir(parents=True, exist_ok=True)

def write_case(name, data):
    p = out / name
    p.write_bytes(data)
    print(f'{name}={hashlib.sha256(data).hexdigest()}')

b = bytearray(base); b[0] ^= 0x01; write_case('mr-03.ramf', b)
b = bytearray(base); b[0:4] = b'BAD!'; write_case('mr-01.ramf', b)
write_case('mr-02.ramf', base[:-1])
write_case('mr-08.ramf', base + b'GARBAGE')
