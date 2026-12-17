import struct, pickle, json, sys
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
TEXT_RVA, TEXT_OFF, TEXT_SIZE = 0x1000, 0x400, 0xd11d1
text = data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]

from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True

# brute force: any 4-byte value in .text that, treated as rip-disp, points into .rdata/.data/init/page
cands = {}
n = len(text)
for i in range(0, n-4):
    v, = struct.unpack_from('<i', text, i)
    if v == 0: continue
    tgt_lo = TEXT_RVA + i + 4 + v   # if disp is last 4 bytes of insn
    if 0xd3000 <= tgt_lo < 0x217400:
        cands.setdefault(tgt_lo, []).append(i + TEXT_RVA)
print("raw disp candidates:", len(cands), file=sys.stderr)

def verify(disp_pos_rva, tgt):
    """disassemble up to 15 bytes before disp_pos, find insn whose rip target == tgt"""
    lo = max(TEXT_RVA, disp_pos_rva - 15)
    buf = text[lo-TEXT_RVA: disp_pos_rva - TEXT_RVA + 4 + 8]
    out = []
    for off in range(0, min(16, len(buf))):
        for ins in md.disasm(buf[off:], lo+off):
            hit = False
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                    t = ins.address + ins.size + op.mem.disp
                    if t == tgt:
                        hit = True
            if hit:
                out.append((ins.address, ins.mnemonic, ins.op_str))
            if len(out) >= 3: break
        if out: break
    return out

pkl = {}
targets = [0xd3340, 0xdf2f0, 0xdf2f8, 0xd7338, 0xd73b8, 0xfc3d0, 0xda800, 0xfafd0, 0xfb730, 0xdab48]
for t in targets:
    ps = cands.get(t, [])
    v = []
    for p in ps:
        v.extend(verify(p, t))
    pkl[t] = {"disp_positions": ps, "verified": v}
    print(hex(t), "disp_positions:", [hex(x) for x in ps[:10]], "verified:", [(hex(a),m,o) for a,m,o in v[:6]])

pickle.dump(cands, open("raw_disp_cands.pkl","wb"))
json.dump({str(k): {"disp_positions": v["disp_positions"], "verified": v["verified"]} for k,v in pkl.items()}, open("xref_bruteforce.json","w"), indent=1)
