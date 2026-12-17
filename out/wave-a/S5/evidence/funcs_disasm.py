#!/usr/bin/env python3
"""O4 helper 2: parse .pdata RUNTIME_FUNCTIONs (function map), and disassemble the two
functions that lea the candidate arrays."""
import struct, json, os, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(BIN, "rb").read()
SECTIONS = [
    (".text",  0x1000,   0xd11d1, 0x400,    0xd1200),
    (".rdata", 0xd3000,  0x10fec, 0xd1600,  0x11000),
    (".data",  0xe4000,  0x129bb4,0xe2600,  0x1a000),
    (".pdata", 0x20e000, 0x6810,  0xfc600,  0x6810),
    ("PAGE",   0x215000, 0xec0,   0x103000, 0xec0),
]
def file_of_rva(rva):
    for name, srva, vsize, raw, rawsz in SECTIONS:
        if srva <= rva < srva + rawsz:
            return raw + (rva - srva), name
    return None, None

# parse .pdata: entries are 12 bytes: BeginAddress, EndAddress, UnwindData
pdata_off, _ = file_of_rva(0x20e000)
nent = 0x6810 // 12
funcs = []
for i in range(nent):
    b, e, u = struct.unpack_from("<III", data, pdata_off + i * 12)
    if b == 0:
        continue
    if 0x1000 <= b < 0xd11d1 + 0x1000:
        funcs.append((b, e))
funcs.sort()
print("pdata funcs in .text:", len(funcs))
def find_func(rva):
    for b, e in funcs:
        if b <= rva < e:
            return b, e
    return None
for r in [0x8d766, 0x8d772, 0x8d7ad, 0x8dacd, 0x8dade]:
    print(f"rva 0x{r:06x} in func {find_func(r)}")

# dump disassembly of those functions with bytes+raw
md = Cs(CS_ARCH_X86, CS_MODE_64)
def disasm_func(b, e, out):
    off, _ = file_of_rva(b)
    code = data[off:off + (e - b)]
    lines = []
    for ins in md.disasm(code, b):
        raw = ins.bytes.hex()
        lines.append(f"{ins.address:08x}  {raw:<24s} {ins.mnemonic:8s} {ins.op_str}")
    txt = "\n".join(lines)
    open(out, "w").write(txt)
    return txt

for r, name in [(0x8d766, "fn_A"), (0x8dacd, "fn_B")]:
    b, e = find_func(r)
    print(f"\n=== {name}: func 0x{b:06x}-0x{e:06x} (file 0x{file_of_rva(b)[0]:06x}) ===")
    t = disasm_func(b, e, os.path.join(os.path.dirname(os.path.abspath(__file__)), f"disasm_{name}_{b:x}.txt"))
    print(t)
json.dump(funcs, open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "funcs_pdata.json"), "w"))
