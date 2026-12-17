import pickle, json
d = pickle.load(open("xref_map.pkl","rb"))
scaled = d["scaled"]; funcs = d["funcs"]; xrefs = d["xrefs"]
# group scaled by function, find functions with movsxd with scale 4
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
text = data[0x400:0x400+0xd11d1]
TEXT_RVA = 0x1000
md = Cs(CS_ARCH_X86, CS_MODE_64)

hits = [s for s in scaled if s[1] in ('movsxd','mov') and s[3]==4]
print("scaled*4 mov/movsxd:", len(hits))
# For each, check the next 1-3 instructions for 'jmp rax' style or 'add reg, base'
import collections
cand = []
for a,m,o,sc in hits:
    # disassemble 24 bytes from a
    buf = text[a-TEXT_RVA:a-TEXT_RVA+32]
    seq = list(md.disasm(buf, a))[:5]
    txt = ' ; '.join(f'{i.mnemonic} {i.op_str}' for i in seq)
    if any(i.mnemonic == 'jmp' and i.op_str.startswith('r') for i in seq[1:4]):
        cand.append((a, txt))
print("movsxd/mov*4 followed by jmp reg:", len(cand))
for a, t in cand[:60]:
    print(hex(a), t)
