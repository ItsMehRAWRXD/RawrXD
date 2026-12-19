import struct, sys
from pathlib import Path

# Valid header/descriptor shape, but tensor payload offset is past EOF.
p = Path(sys.argv[1]); name = b'bad_tensor'; desc = struct.pack('<Q', len(name))+name
desc += struct.pack('<IQ', 1, 32) + struct.pack('<I', 2) + struct.pack('<Q', 0xfffffffffffffff0)
p.write_bytes(b'GGUF' + struct.pack('<IQQ', 3, 1, 0) + desc)
