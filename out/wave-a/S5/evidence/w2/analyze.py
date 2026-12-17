import struct, json
from capstone import *
from capstone.x86_const import X86_OP_MEM, X86_REG_RIP

PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S5/evidence/w2/analysis.json"
IB = 0x140000000

SECS = [
    (".text",  0x1000,   0x400,   0xd1200),
    (".rdata", 0xd3000,  0xd1600, 0x11000),
    (".data",  0xe4000,  0xe2600, 0x1a000),
    (".pdata", 0x20e000, 0xfc600, 0x6810),
    ("PAGE",   0x215000, 0x103000, 0xec0),
]
data = open(PATH, "rb").read()

def off_to_rva(off):
    for n, r, o, s in SECS:
        if o <= off < o + s:
            return r + (off - o), n
    return None, None

# --- .pdata functions
p_off, p_rva, p_size = 0xfc600, 0x20e000, 0x6810
funcs = []
for i in range(0, p_size, 12):
    b, e, u = struct.unpack_from("<III", data, p_off + i)
    if b == 0 and e == 0:
        continue
    funcs.append((b, e))
funcs.sort()
fstarts = [f[0] for f in funcs]
print("pdata entries:", len(funcs), "first:", hex(funcs[0][0]), "last end:", hex(funcs[-1][1]))

def owner(rva):
    # largest start <= rva
    lo, hi = 0, len(fstarts) - 1
    ans = None
    while lo <= hi:
        mid = (lo + hi)//2
        if fstarts[mid] <= rva:
            ans = mid; lo = mid + 1
        else:
            hi = mid - 1
    if ans is None: return None
    b, e = funcs[ans]
    return {"start": b, "end": e, "contains": b <= rva < e}

# --- capstone scan of .text for RIP-relative refs
t_rva, t_off, t_size = 0x1000, 0x400, 0xd1200
md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
refs = []   # (insn_rva, target_rva, mnem, text)
for insn in md.disasm(data[t_off:t_off+t_size], IB + t_rva):
    for op in insn.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            tgt = insn.address + insn.size + op.mem.disp - IB
            refs.append((insn.address - IB, tgt, insn.mnemonic, f"{insn.mnemonic} {insn.op_str}"))
print("rip-rel refs in .text:", len(refs))

def refs_to(rva, tol=0):
    return [r for r in refs if rva - tol <= r[1] <= rva + tol]

targets = {
    "0xd3e50": 0xd3e50, "0xd3ec0": 0xd3ec0, "0xd3f04": 0xd3f04, "0xd3f18": 0xd3f18,
    "0xfc090": 0xfc090, "0xfc140": 0xfc140,
}
res = {}
for k, v in targets.items():
    rr = refs_to(v, 0)
    res[k] = rr
    print(k, len(rr), rr[:10])

# broaden: any refs into .rdata window 0xd3d00..0xd4000
print("\n-- refs into 0xd3c00..0xd4200 --")
win = [r for r in refs if 0xd3c00 <= r[1] <= 0xd4200]
for r in win[:200]:
    o = owner(r[0])
    print(hex(r[0]), r[3], "->", hex(r[1]), "func", hex(o["start"]) if o else None, o["contains"] if o else None)

# absolute 8-byte pointers ImageBase+RVA
print("\n-- abs pointers --")
def find_abs(rva):
    pat = struct.pack("<Q", IB + rva)
    hits = []
    pos = 0
    while True:
        i = data.find(pat, pos)
        if i < 0: break
        hits.append(i)
        pos = i + 1
    return [(h, off_to_rva(h)) for h in hits]

for k, v in targets.items():
    hits = find_abs(v)
    print(k, "abs ptr hits:", [(hex(h), hex(rr) if rr else None, n) for h, (rr, n) in hits])

# --- context dumps for rdata candidates
def dump(off, n):
    blob = data[off:off+n]
    out = []
    for i in range(0, n, 16):
        chunk = blob[i:i+16]
        hexs = " ".join(f"{b:02x}" for b in chunk)
        asc = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        out.append(f"{off+i:08x}  {hexs:<47}  {asc}")
    return out

for rva in (0xd3e50, 0xd3ec0, 0xd3f04, 0xd3f18):
    off = rva - 0x1a00
    print(f"\n== dump around rva {rva:#x} file {off:#x} ==")
    print("\n".join(dump(off - 0x40, 0x100)))

# dump .data region after second known array
print("\n== .data 0xfc180..0xfc260 (file 0xfa780) ==")
print("\n".join(dump(0xfc180 - 0x1a00, 0xe0)))

print("\n== .data 0xfc090..0xfc1f0 hexdiff arrays ==")
a = data[0xfa690:0xfa690+0xb0]
b = data[0xfa740:0xfa740+0xb0]
print("identical:", a == b)
for i in range(0, 0xb0, 8):
    x = struct.unpack_from("<II", a, i); y = struct.unpack_from("<II", b, i)
    if x != y or i < 0x10 or i >= 0xa0:
        print(hex(i), x, y, "DIFF" if x != y else "")

json.dump({"refs": [[r[0], r[1], r[3]] for r in refs[:0]], "func_count": len(funcs),
           "target_refs": {k: v for k, v in res.items()}}, open(OUT, "w"), indent=1)
