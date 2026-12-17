import pickle
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
text = data[0x400:0x400+0xd11d1]; TEXT_RVA=0x1000
d = pickle.load(open("xref_map.pkl","rb")); funcs = d["funcs"]
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
hits=[]
for b,e in funcs:
    for ins in md.disasm(text[b-TEXT_RVA:e-TEXT_RVA], b):
        for op in ins.operands:
            if op.type == X86_OP_IMM and (op.imm & 0xffffff00) == 0xe4400000:
                hits.append((ins.address, ins.mnemonic, ins.op_str)); break
print("imm 0xe44000xx in .text:", len(hits))
for a,m,o in hits: print(hex(a), m, o)
