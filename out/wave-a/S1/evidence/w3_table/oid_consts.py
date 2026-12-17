import pickle, struct
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_IMM
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
TEXT_RVA, TEXT_OFF, TEXT_SIZE = 0x1000, 0x400, 0xd11d1
text = data[TEXT_OFF:TEXT_OFF+TEXT_SIZE]
d = pickle.load(open("xref_map.pkl","rb")); funcs = d["funcs"]
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
hits = []
for b,e in funcs:
    for ins in md.disasm(text[b-TEXT_RVA:e-TEXT_RVA], b):
        for op in ins.operands:
            if op.type == X86_OP_IMM and 0x0d000000 <= op.imm <= 0x0dffffff:
                hits.append((ins.address, ins.mnemonic, ins.op_str))
                break
print("imm 0x0d...... hits:", len(hits))
for a,m,o in hits[:60]:
    print(hex(a), m, o)
import json
json.dump([[a,m,o] for a,m,o in hits], open("oid_const_hits.json","w"), indent=0)
