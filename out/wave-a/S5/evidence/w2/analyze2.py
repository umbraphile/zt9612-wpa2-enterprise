import struct, json
from capstone import *
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
IB = 0x140000000
data = open(PATH, "rb").read()
SECS = [
    (".text",  0x1000,   0x400,   0xd1200),
    (".rdata", 0xd3000,  0xd1600, 0x11000),
    (".data",  0xe4000,  0xe2600, 0x1a000),
    (".pdata", 0x20e000, 0xfc600, 0x6810),
    ("PAGE",   0x215000, 0x103000, 0xec0),
]
CIPHERS = {0,1,2,4,5,6,8,9,10,11,12,0x100,0x101}
def is_auth(a): return (1 <= a <= 11) or (0x80000000 <= a <= 0x8000ffff)
def ok(a,c): return is_auth(a) and c in CIPHERS

# 1) runs starting with (1,0), >=2 pairs, any byte alignment
print("== runs starting with (1,0), >=2 pairs ==")
for name, rva, off, size in SECS:
    blob = data[off:off+size]
    n = len(blob)
    hits = []
    pos = 0
    pat = struct.pack("<II", 1, 0)
    while True:
        i = blob.find(pat, pos)
        if i < 0: break
        # extend
        cnt = 1
        while i + 8*(cnt+1) <= n:
            a2, c2 = struct.unpack_from("<II", blob, i + 8*cnt)
            if ok(a2, c2): cnt += 1
            else: break
        if cnt >= 2:
            hits.append((rva+i, off+i, cnt, [struct.unpack_from("<II", blob, i+8*k) for k in range(min(cnt,20))]))
        pos = i + 1
    for h in hits:
        print(name, "rva", hex(h[0]), "file", hex(h[1]), "n=", h[2], h[3][:12])

# 2) disasm around .rdata-ref sites
print("\n== disasm around refs into .rdata tables ==")
t_off, t_rva = 0x400, 0x1000
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
def dis(rva_start, nbytes):
    va = IB + rva_start
    for insn in md.disasm(data[t_off + (rva_start-t_rva): t_off + (rva_start-t_rva) + nbytes], va):
        extra = ""
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt = insn.address + insn.size + op.mem.disp - IB
                extra += f"  -> {tgt:#x}"
        print(f"  {insn.address-IB:#x}: {insn.mnemonic} {insn.op_str}{extra}")

for start, label in [(0x1260, "ref 0xd3e50 (func 0x1150)"), (0x1660, "ref 0xd3e50 (func 0x15a0)"),
                     (0x2010, "ref 0xd3ed8 (func 0x1d60)"), (0x4bc0, "ref 0xd3ed8 (0x4bf4)"),
                     (0x5f50, "ref 0xd3eb8/ebc (func 0x5e60)"), (0x8670, "ref 0xd3e60 (func 0x8654)")]:
    print("\n--", label, "--")
    dis(start, 0x60)

# 3) refs to .data region 0xfc1e0..0xfc230
print("\n== rip-rel refs to 0xfc180..0xfc260 ==")
md.detail = True
for insn in md.disasm(data[t_off:t_off+0xd1200], IB+t_rva):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            tgt = insn.address + insn.size + op.mem.disp - IB
            if 0xfc180 <= tgt <= 0xfc260:
                print(f"  {insn.address-IB:#x}: {insn.mnemonic} {insn.op_str} -> {tgt:#x}")

# 4) dump .data 0xfc1e0..0xfc240 as u32 and u16
print("\n== .data u32 dump 0xfc1e0..0xfc240 ==")
off = 0xfc1e0 - 0x1a00
print("u32:", [hex(x) for x in struct.unpack_from("<24I", data, off)])
print("pairs8:", [struct.unpack_from("<II", data, off+i) for i in range(0, 0x60, 8)])
print("u16:", [struct.unpack_from("<H", data, off+i)[0] for i in range(0, 0x60, 2)])
