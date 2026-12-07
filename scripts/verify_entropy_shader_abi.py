#!/usr/bin/env python3
"""Validate the REAPSELF Vulkan entropy completion ABI against shader and host.

This is a source and SPIR-V compilation contract, NOT GPU inference parity.
"""
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
SHADER = ROOT / "src/deep2/shaders/deep2_entropy_decode.comp"
HOST = ROOT / "src/deep2/vulkan_compute.cpp"
HEADER = ROOT / "src/deep2/vulkan_compute.h"

def require(ok, message):
    if not ok:
        raise RuntimeError(message)

def main():
    shader, host, header = (p.read_text(encoding="utf-8") for p in (SHADER, HOST, HEADER))
    require(re.search(r"layout\s*\(\s*set\s*=\s*0\s*,\s*binding\s*=\s*2\b", shader),
            "completion descriptor missing from entropy shader")
    require("decodeStatus[0] = 0u" in shader and "decodeStatus[0] = 1u" in shader
            and "decodeStatus[0] = 2u" in shader, "shader status transitions incomplete")
    # Every aborting return after thread-0 election must publish an explicit error.
    main_source = shader.split("    decodeStatus[0] = 0u;", 1)[-1]
    early_returns = re.findall(r"return\s*;", main_source)
    errors = re.findall(r"decodeStatus\[0\]\s*=\s*2u\s*;\s*return\s*;", main_source)
    require(len(early_returns) == len(errors), "unreported early shader return")
    require("DeviceBuf enc, dec, status;" in header, "per-context completion buffer missing")
    require(host.count("w[2].dstBinding = 2") == 2, "both entropy submission paths require status binding")
    require(host.count("vkUpdateDescriptorSets(device_, 3, w, 0, nullptr)") == 2,
            "entropy descriptor updates must include three bindings")
    require("if (status != 1u) { failStage = 16; break; }" in host,
            "synchronous completion gate missing")
    require(host.count("ok = ok && status == 1u;") == 2,
            "asynchronous host and zero-copy lease completion gates missing")
    require("destroyBuffer(c.status);" in host, "completion buffer teardown missing")
    require("c.enc.size + c.dec.size + c.status.size" in host,
            "completion buffer missing from VRAM accounting")
    compiler = shutil.which("glslangValidator")
    require(compiler is not None, "glslangValidator is required for shader acceptance")
    with tempfile.TemporaryDirectory(prefix="rawrxd-entropy-abi-") as folder:
        spv = pathlib.Path(folder) / "entropy.spv"
        subprocess.run([compiler, "-V", "-S", "comp", str(SHADER), "-o", str(spv)],
                       check=True, capture_output=True, text=True)
        validator = shutil.which("spirv-val")
        require(validator is not None, "spirv-val is required for SPIR-V validation")
        subprocess.run([validator, str(spv)], check=True, capture_output=True, text=True)
        require(spv.stat().st_size > 20, "empty compiled SPIR-V")
    print("REAPSELF_ENTROPY_COMPLETION_ABI=PASS")
    print("REAPSELF_ENTROPY_SPIRV_VALIDATION=PASS")
    print("REAPSELF_ENTROPY_GPU_PARITY=UNVERIFIED")
    return 0

if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"REAPSELF_ENTROPY_COMPLETION_ABI=FAIL: {exc}", file=sys.stderr)
        sys.exit(1)
