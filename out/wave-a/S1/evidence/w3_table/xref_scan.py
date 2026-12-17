import struct, json, sys, pickle
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_REG_RIP

PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
TEXT_RVA, TEXT_OFF, TEXT_SIZE = 0x1000, 0x400, 0xd11d1
text = data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]

# .pdata: rva 0x20e000, raw 0xfc600, size 0x6810
PD_RVA, PD_OFF, PD_SIZE = 0x20e000, 0xfc600, 0x6810
funcs = []
for i in range(PD_SIZE//12):
    b, e, u = struct.unpack_from('<III', data, PD_OFF+i*12)
    if b == 0 and e == 0: continue
    if not (TEXT_RVA <= b < TEXT_RVA+TEXT_SIZE and b < e <= TEXT_RVA+TEXT_SIZE):
        continue
    funcs.append((b, e))
funcs = sorted(set(funcs))
print("pdata funcs:", len(funcs), file=sys.stderr)

md = Cs(CS_ARCH_X86, CS_MODE_64)
md.detail = True
xrefs = {}   # target rva -> list of (instr_rva, mnem, opstr)
scaled = []  # instructions with index*scale and memory operand
nins = 0
bad = 0
for b, e in funcs:
    chunk = text[b-TEXT_RVA:e-TEXT_RVA]
    # skip functions with leading non-code gaps: disassemble linearly in function range
    for ins in md.disasm(chunk, b):
        nins += 1
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tgt = ins.address + ins.size + op.mem.disp
                xrefs.setdefault(tgt, []).append((ins.address, ins.mnemonic, ins.op_str))
        # detect scaled index memory access
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.index != 0 and op.mem.scale > 1:
                scaled.append((ins.address, ins.mnemonic, ins.op_str, op.mem.scale))
                break
print("instructions:", nins, "xref targets:", len(xrefs), "scaled insns:", len(scaled), file=sys.stderr)
pickle.dump({"funcs": funcs, "xrefs": xrefs, "scaled": scaled}, open("xref_map.pkl","wb"))
print("saved", file=sys.stderr)
