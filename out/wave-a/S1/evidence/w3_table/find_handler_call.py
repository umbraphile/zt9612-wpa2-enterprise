import pickle
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
text = data[0x400:0x400+0xd11d1]; TEXT_RVA=0x1000
d = pickle.load(open("xref_map.pkl","rb")); funcs = d["funcs"]
md = Cs(CS_ARCH_X86, CS_MODE_64)
hits=[]
for b,e in funcs:
    for ins in md.disasm(text[b-TEXT_RVA:e-TEXT_RVA], b):
        if ins.mnemonic in ('call','jmp') and ('0x80]' in ins.op_str or '0x78]' in ins.op_str):
            hits.append((ins.address, ins.mnemonic, ins.op_str))
print(len(hits))
for a,m,o in hits[:80]: print(hex(a), m, o)
