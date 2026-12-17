#!/usr/bin/env python3
"""O4 helper 3: callers of the array-referencing function 0x8d6a8; and search all
RIP-relative refs to the exact array RPAs; list functions and callers."""
import struct, json, os
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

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

def scan_refs(lo, hi):
    hits = []
    lo_rva, hi_rva = lo, hi
    for off in range(0, len(data) - 8, 1):
        v = struct.unpack_from("<Q", data, off)[0]
        if 0x140000000 + lo_rva <= v < 0x140000000 + hi_rva:
            hits.append(("abs", off, v - 0x140000000))
    return hits

# any absolute ptr into whole .data candidate neighborhood 0xfc080..0xfc260
print("abs ptr into 0xfc080..0xfc260:", [(hex(o), hex(r)) for _, o, r in scan_refs(0xfc080, 0xfc260)])

# callers of 0x8d6a8 (rel32 call) and of 0x8ae6c, 0x86f44
targets = {0x8d6a8: "cap_filler", 0x8d460: "sub_8d460"}
text_off = 0x400
text = data[text_off:text_off + 0xd1200]
md = Cs(CS_ARCH_X86, CS_MODE_64)
callers = []
for ins in md.disasm(text, 0x1000):
    if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
        try:
            t = int(ins.op_str, 16)
        except ValueError:
            continue
        if t in targets:
            callers.append((t, ins.address, ins.mnemonic + " " + ins.op_str))
print("callers:", [(hex(t), hex(a), targets[t]) for t, a, _ in callers])
for t, a, _ in sorted(callers):
    print(f"  call 0x{t:x} from rva 0x{a:x}")

# find function starts containing those call sites, using pdata
pdata_off, _ = file_of_rva(0x20e000)
funcs = []
for i in range(0x6810 // 12):
    b, e, u = struct.unpack_from("<III", data, pdata_off + i * 12)
    if 0x1000 <= b < 0xd21d1:
        funcs.append((b, e))
funcs.sort()
def find_func(rva):
    for b, e in funcs:
        if b <= rva < e:
            return b, e
    return None
for t, a, _ in callers:
    print(f"caller site 0x{a:x} in func {find_func(a)}")

# also list all callers of the caller funcs (one level up)
caller_funcs = {find_func(a)[0] for t, a, _ in callers}
print("caller funcs:", [hex(x) for x in caller_funcs])
ups = []
for ins in md.disasm(text, 0x1000):
    if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
        try:
            t = int(ins.op_str, 16)
        except ValueError:
            continue
        if t in caller_funcs:
            ups.append((t, ins.address))
for t, a in ups:
    print(f"  call 0x{t:x} (caller of cap_filler) from rva 0x{a:x} in func {find_func(a)}")
