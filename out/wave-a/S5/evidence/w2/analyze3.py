import struct, json
from capstone import *
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
W = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S5/evidence/w2/"
IB = 0x140000000
data = open(PATH, "rb").read()
SECS = [(".text",0x1000,0x400,0xd1200),(".rdata",0xd3000,0xd1600,0x11000),
        (".data",0xe4000,0xe2600,0x1a000),(".pdata",0x20e000,0xfc600,0x6810),("PAGE",0x215000,0x103000,0xec0)]

groups = json.load(open(W + "pairs_scan.json"))
print("ALL GROUPS:", len(groups))
for g in groups:
    print(g["section"], g["rva_hex"], "file", g["file_offset_hex"], "n=", g["count"], "real=", g["real_pairs"], g["pairs"])

def dump(off, n, base_rva=None):
    blob = data[off:off+n]
    for i in range(0, n, 16):
        ch = blob[i:i+16]
        print(f"{base_rva+i if base_rva is not None else off+i:08x}  " + " ".join(f"{b:02x}" for b in ch).ljust(47) + "  " + "".join(chr(b) if 32<=b<127 else "." for b in ch))

print("\n== context: .rdata 0xd3e30..0xd3f30 (file 0xd2430) ==")
dump(0xd3e30-0x1a00, 0x100, 0xd3e30)
print("\n== context: .rdata 0xe3b60..0xe3c00 (file 0xe2198) ==")
dump(0xe3b60-0x1a00, 0xa0, 0xe3b60)
print("\n== context: .data 0xe5e10..0xe5e70 (file 0xe4410) ==")
dump(0xe5e10-0x1a00, 0x60, 0xe5e10)
print("\n== context: .data 0xfc000..0xfc095 (file 0xfa600) ==")
dump(0xfc000-0x1a00, 0x98, 0xfc000)

# pdata funcs
funcs = []
for i in range(0, 0x6810, 12):
    b, e, u = struct.unpack_from("<III", data, 0xfc600 + i)
    if b or e: funcs.append((b, e))
funcs.sort(); fstarts = [f[0] for f in funcs]
def fowner(rva):
    lo, hi, ans = 0, len(fstarts)-1, None
    while lo <= hi:
        mid = (lo+hi)//2
        if fstarts[mid] <= rva: ans = mid; lo = mid+1
        else: hi = mid-1
    if ans is None: return None
    b, e = funcs[ans]
    return (b, e, b <= rva < e)

md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
refs = []
for insn in md.disasm(data[0x400:0x400+0xd1200], IB+0x1000):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            refs.append((insn.address-IB, insn.address+insn.size+op.mem.disp-IB, f"{insn.mnemonic} {insn.op_str}"))
print("\nrip-rel refs:", len(refs))

def window(a, b):
    r = [x for x in refs if a <= x[1] < b]
    print(f"\n-- refs into {a:#x}..{b:#x}: {len(r)} --")
    for x in r[:40]:
        o = fowner(x[0])
        print(f"  {x[0]:#x}: {x[2]} -> {x[1]:#x}   func {o[0]:#x}..{o[1]:#x} contains={o[2]}" if o else f"  {x[0]:#x}: {x[2]} -> {x[1]:#x}")

window(0xfc030, 0xfc040)
window(0xe3b80, 0xe3bc0)
window(0xe5e30, 0xe5e50)
window(0xd3e40, 0xd3f40)
window(0xfc1e0, 0xfc260)

# abs pointers
print("\n-- abs 8-byte pointers --")
for rva in (0xd3e50,0xd3e58,0xd3e60,0xd3ec0,0xd3ed8,0xd3f04,0xd3f18,0xe3ba8,0xe5e3c,0xfc030,0xfc090,0xfc140,0xfc1f0):
    pat = struct.pack("<Q", IB+rva)
    hits = [i for i in range(len(data)) if data.startswith(pat, i)] if False else []
    pos = 0
    while True:
        i = data.find(pat, pos)
        if i < 0: break
        hits.append(i); pos = i+1
    print(f"  {rva:#x}: abs hits {[hex(h) for h in hits]}")

# clean disasm from function starts
def dis_func(start, max_bytes=0x140, stop_at=None):
    print(f"\n== func {start:#x} ==")
    end = start + max_bytes
    for insn in md.disasm(data[0x400+(start-0x1000):0x400+(end-0x1000)], IB+start):
        extra = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                extra += f"   ; -> {insn.address+insn.size+op.mem.disp-IB:#x}"
        print(f"  {insn.address-IB:#x}: {insn.mnemonic} {insn.op_str}{extra}")

dis_func(0x8654, 0x100)
dis_func(0x8d6a8, 0x4a0, None)
