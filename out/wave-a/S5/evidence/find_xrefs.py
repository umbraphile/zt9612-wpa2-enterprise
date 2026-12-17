#!/usr/bin/env python3
"""O4 helper: find absolute pointers (IMAGE_BASE+rva) and RIP-relative xrefs into the
candidate pair-array region of .data, plus disassemble the referencing functions."""
import struct, json, os, sys, hashlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(BIN, "rb").read()
IMAGE_BASE = 0x140000000
SECTIONS = [
    (".text",  0x1000,   0xd11d1, 0x400,    0xd1200),
    (".rdata", 0xd3000,  0x10fec, 0xd1600,  0x11000),
    (".data",  0xe4000,  0x129bb4,0xe2600,  0x1a000),
    (".pdata", 0x20e000, 0x6810,  0xfc600,  0x6810),
    ("PAGE",   0x215000, 0xec0,   0x103000, 0xec0),
]
def rva_of(off):
    for name, rva, vsize, raw, rawsz in SECTIONS:
        if raw <= off < raw + rawsz:
            return name, rva + (off - raw)
    return None, None
def file_of_rva(rva):
    for name, srva, vsize, raw, rawsz in SECTIONS:
        if srva <= rva < srva + rawsz:
            return raw + (rva - srva), name
    return None, None

TARGET_OFFS = [0xfa690, 0xfa698, 0xfa6a0, 0xfa6a8, 0xfa740, 0xfa748, 0xfa750, 0xfa728, 0xfa738]
target_rvas = {rva_of(o)[1]: o for o in TARGET_OFFS if rva_of(o)[1]}
print("target rvas:", {hex(k): hex(v) for k, v in target_rvas.items()})

# ---- 1. absolute pointers (8-byte LE) anywhere in the file pointing into region
lo_rva, hi_rva = 0xfc080, 0xfc220
hits_abs = []
for off in range(0, len(data) - 8, 1):
    v = struct.unpack_from("<Q", data, off)[0]
    if IMAGE_BASE + lo_rva <= v < IMAGE_BASE + hi_rva and (v & 3) == 0:
        hits_abs.append((off, v - IMAGE_BASE))
print("abs pointers into 0xfc080..0xfc220:", len(hits_abs))
for off, r in hits_abs:
    sec, rr = rva_of(off)
    print(f"  at file 0x{off:06x} rva 0x{rr:06x} ({sec}) -> 0x{v:x} rva 0x{r:06x}")

# ---- 2. disassemble .text, find RIP-relative references into region
text = data[0x400:0x400 + 0xd1200]
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
xrefs = []
for ins in md.disasm(text, 0x1000):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == 0x29:  # RIP
            tgt = ins.address + ins.size + op.mem.disp
            if lo_rva <= tgt < hi_rva:
                xrefs.append({"insn_rva": ins.address, "insn": f"{ins.mnemonic} {ins.op_str}", "target_rva": tgt})
    # imm points too
    for op in ins.operands:
        if op.type == X86_OP_IMM and 0x140000000 + lo_rva <= op.imm < 0x140000000 + hi_rva:
            xrefs.append({"insn_rva": ins.address, "insn": f"{ins.mnemonic} {ins.op_str}", "target_rva": op.imm - 0x140000000})
print("RIP-rel/imm xrefs into region:", len(xrefs))
for x in xrefs:
    print(f"  rva 0x{x['insn_rva']:06x}: {x['insn']:45s} -> rva 0x{x['target_rva']:06x} (file 0x{file_of_rva(x['target_rva'])[0]:06x})")

json.dump({"abs": [(o, r) for o, r in hits_abs], "xrefs": xrefs},
          open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "xrefs_region.json"), "w"), indent=1)
