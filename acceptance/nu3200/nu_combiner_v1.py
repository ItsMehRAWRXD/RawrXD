#!/usr/bin/env python3
"""Deterministic, evidence-backed GGUF inventory and sparse logical combiner.

This is a NEW contract (NU_COMBINER_CONTRACT_V1), not a reconstruction of an
unavailable historical NU binary. It maps only verified tensor payload bytes;
all remaining logical capacity is unmapped.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

CONTRACT = "NU_COMBINER_CONTRACT_V1"
LOGICAL_CAPACITY = 3_435_973_836_800  # 3,200 GiB
LOGICAL_ALIGNMENT = 64
# GGML type -> (elements per block, bytes per block). Unknown types fail closed.
GGML_BLOCKS: dict[int, tuple[int, int]] = {
    0:(1,4), 1:(1,2), 2:(32,18), 3:(32,20), 6:(32,22), 7:(32,24),
    8:(32,34), 9:(32,40), 10:(256,84), 11:(256,110), 12:(256,144),
    13:(256,176), 14:(256,210), 15:(256,292), 16:(256,66),
    17:(256,74), 18:(256,98), 19:(256,50), 20:(32,18),
    21:(256,110), 22:(256,82), 23:(256,136), 24:(1,1),
    25:(1,2), 26:(1,4), 27:(1,8), 28:(1,8), 29:(256,56), 30:(1,2),
}

class ContractError(ValueError):
    pass

def tensor_nbytes(qtype: int, dims: Iterable[int]) -> int:
    shape = [int(x) for x in dims]
    if not shape or any(x <= 0 for x in shape):
        raise ContractError(f"invalid tensor dimensions: {shape}")
    if qtype not in GGML_BLOCKS:
        raise ContractError(f"unsupported GGML type {qtype}; refusing to guess byte size")
    block, block_bytes = GGML_BLOCKS[qtype]
    if shape[0] % block:
        raise ContractError(f"dimension[0]={shape[0]} is not divisible by quantization block {block}")
    rows = 1
    for dim in shape[1:]:
        rows *= dim
    return (shape[0] // block) * block_bytes * rows

def sha256_file(path: Path, chunk_size: int = 8 * 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()

def align_up(value: int, alignment: int = LOGICAL_ALIGNMENT) -> int:
    return (value + alignment - 1) // alignment * alignment

@dataclass(frozen=True)
class Tensor:
    name: str
    qtype: int
    dims: tuple[int, ...]
    file_offset: int
    nbytes: int
    logical_offset: int
    shard_id: str
    path: str

    @property
    def logical_end(self) -> int:
        return self.logical_offset + self.nbytes

def _get_offset(tensor: dict[str, Any], shard: dict[str, Any]) -> int:
    """Accept absolute offsets or GGUF data-relative offsets plus data_offset."""
    off = int(tensor.get("offset", 0))
    basis = str(shard.get("offset_basis", "absolute_file"))
    if basis == "gguf_data_relative":
        if "data_offset" not in shard:
            raise ContractError("gguf_data_relative offsets require shard.data_offset")
        off += int(shard["data_offset"])
    elif basis != "absolute_file":
        raise ContractError(f"unknown offset_basis {basis!r}")
    return off

def build_catalog(report: dict[str, Any], logical_capacity: int = LOGICAL_CAPACITY) -> tuple[list[Tensor], dict[str, Any]]:
    shards = report.get("shards")
    if not isinstance(shards, list) or not shards:
        raise ContractError("combo report must contain a non-empty shards array")
    entries: list[dict[str, Any]] = []
    shard_receipts: list[dict[str, Any]] = []
    seen_paths: set[str] = set()
    seen_names: set[str] = set()
    for shard_no, shard in enumerate(shards):
        p = Path(str(shard.get("path", ""))).expanduser()
        if not p.is_file():
            raise ContractError(f"missing shard file: {p}")
        canonical = str(p.resolve())
        key = os.path.normcase(canonical)
        if key in seen_paths:
            raise ContractError(f"duplicate shard path: {canonical}")
        seen_paths.add(key)
        size = p.stat().st_size
        digest = sha256_file(p)
        shard_id = digest[:16]
        shard_receipts.append({"shard_index":shard_no,"path":canonical,"size":size,"sha256":digest,"shard_id":shard_id})
        raw_tensors = shard.get("tensors", [])
        if not isinstance(raw_tensors, list):
            raise ContractError(f"shard tensors must be a list: {canonical}")
        for raw in raw_tensors:
            name = str(raw.get("name", ""))
            if not name or name in seen_names:
                raise ContractError(f"empty or duplicate tensor name: {name!r}")
            seen_names.add(name)
            qtype = int(raw.get("qtype", raw.get("type", -1)))
            dims = tuple(int(v) for v in raw.get("dims", []))
            length = tensor_nbytes(qtype, dims)
            offset = _get_offset(raw, shard)
            if offset < 0 or offset + length > size:
                raise ContractError(f"tensor {name}: file extent [{offset},{offset+length}) outside {size}-byte shard")
            entries.append({"name":name,"qtype":qtype,"dims":dims,"file_offset":offset,"nbytes":length,"shard_id":shard_id,"path":canonical,"shard_index":shard_no})
    # Validate physical extents per shard. Alignment gaps are permitted; overlap is not.
    for shard in shard_receipts:
        extents = sorted((e for e in entries if e["path"] == shard["path"]), key=lambda e:e["file_offset"])
        previous_end = 0
        for e in extents:
            if e["file_offset"] < previous_end:
                raise ContractError(f"overlapping tensor extent at {e['name']}")
            previous_end = e["file_offset"] + e["nbytes"]
    # Stable, newly-defined packing order; not claimed to match absent NU routing.
    entries.sort(key=lambda e:(e["shard_index"], e["file_offset"], e["name"]))
    cursor = 0
    tensors: list[Tensor] = []
    for e in entries:
        cursor = align_up(cursor)
        end = cursor + e["nbytes"]
        if end > logical_capacity:
            raise ContractError(f"actual tensor inventory exceeds logical capacity at {e['name']}")
        tensors.append(Tensor(e["name"],e["qtype"],tuple(e["dims"]),e["file_offset"],e["nbytes"],cursor,e["shard_id"],e["path"]))
        cursor = end
    total = sum(t.nbytes for t in tensors)
    summary = {
        "contract":CONTRACT,"contract_status":"new_specification_not_historical_reconstruction",
        "logical_capacity_bytes":logical_capacity,"mapped_tensor_bytes":total,
        "unmapped_capacity_bytes":logical_capacity-cursor,
        "packed_extent_bytes":cursor,"tensor_count":len(tensors),
        "shard_count":len(shard_receipts),"shards":shard_receipts,
        "packing":"stable shard-index/file-offset/name order; 64-byte logical alignment",
        "unknown_ranges":"unmapped; reads fail closed; no synthetic tensor contents",
    }
    return tensors, summary

def plan_read(tensors: list[Tensor], logical_offset: int, length: int, logical_capacity: int = LOGICAL_CAPACITY) -> list[dict[str, Any]]:
    if logical_offset < 0 or length < 0 or logical_offset + length > logical_capacity:
        raise ContractError("logical read range is outside Fabric capacity")
    if length == 0:
        return []
    end = logical_offset + length
    cursor = logical_offset
    plan: list[dict[str, Any]] = []
    ordered = sorted(tensors, key=lambda t:t.logical_offset)
    while cursor < end:
        match = next((t for t in ordered if t.logical_offset <= cursor < t.logical_end), None)
        if match is None:
            raise ContractError(f"logical range contains unmapped byte at {cursor}")
        take = min(end, match.logical_end) - cursor
        plan.append({"tensor":match.name,"path":match.path,"shard_id":match.shard_id,
                     "file_offset":match.file_offset + (cursor-match.logical_offset),
                     "logical_offset":cursor,"length":take})
        cursor += take
    return plan

def read_logical(tensors: list[Tensor], logical_offset: int, length: int, logical_capacity: int = LOGICAL_CAPACITY) -> bytes:
    chunks=[]
    for segment in plan_read(tensors, logical_offset, length, logical_capacity):
        with open(segment["path"], "rb") as f:
            f.seek(segment["file_offset"])
            data=f.read(segment["length"])
        if len(data) != segment["length"]:
            raise ContractError(f"short physical read for tensor {segment['tensor']}")
        chunks.append(data)
    return b"".join(chunks)

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--combo",type=Path,required=True)
    ap.add_argument("--index",type=Path,required=True)
    ap.add_argument("--summary",type=Path,required=True)
    ap.add_argument("--logical-capacity",type=int,default=LOGICAL_CAPACITY)
    args=ap.parse_args()
    report=json.loads(args.combo.read_text(encoding="utf-8"))
    tensors,summary=build_catalog(report,args.logical_capacity)
    args.index.parent.mkdir(parents=True,exist_ok=True)
    with args.index.open("w",encoding="utf-8",newline="\n") as out:
        for t in tensors:
            out.write(json.dumps({"contract":CONTRACT,"name":t.name,"type":t.qtype,"dims":t.dims,
                "file_offset":t.file_offset,"nbytes":t.nbytes,"logical_offset":t.logical_offset,
                "logical_end":t.logical_end,"shard_id":t.shard_id,"path":t.path},separators=(",",":"))+"\n")
    args.summary.parent.mkdir(parents=True,exist_ok=True)
    args.summary.write_text(json.dumps(summary,indent=2)+"\n",encoding="utf-8")
    print(json.dumps({k:v for k,v in summary.items() if k!="shards"},separators=(",",":")))
    return 0

if __name__ == "__main__":
    try: raise SystemExit(main())
    except (ContractError, OSError, json.JSONDecodeError) as exc:
        print(f"NU_COMBINER_CONTRACT_V1: ERROR: {exc}")
        raise SystemExit(2)
