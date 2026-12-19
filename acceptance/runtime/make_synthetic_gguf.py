import struct, sys
from pathlib import Path

def make(path, name, dims, typ):
    desc = bytearray()
    desc += struct.pack('<Q', len(name)) + name
    desc += struct.pack('<I', 1) + struct.pack('<Q', dims)
    desc += struct.pack('<I', typ)
    data_off = 24 + len(desc) + 8
    desc += struct.pack('<Q', data_off)
    block_bytes = {0: 4, 1: 2, 2: 18, 8: 34}[typ]
    block_elems = 32 if typ in (2, 8) else 1
    payload = bytes((i * 17 + typ) & 255 for i in range((dims // block_elems) * block_bytes))
    path.write_bytes(b'GGUF' + struct.pack('<IQQ', 3, 1, 0) + desc + payload)

out = Path(sys.argv[1]); out.mkdir(parents=True, exist_ok=True)
make(out/'synthetic_q4.gguf', b'tensor_q4', 32, 2)
make(out/'synthetic_q8.gguf', b'tensor_q8', 32, 8)
make(out/'synthetic_f32.gguf', b'tensor_f32', 32, 0)
