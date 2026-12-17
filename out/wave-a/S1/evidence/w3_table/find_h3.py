import pickle
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
PATH = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
data = open(PATH, 'rb').read()
text = data[0x400:0x400+0xd11d1]; TEXT_RVA=0x1000
d = pickle.load(open("xref_map.pkl","rb")); funcs = d["funcs"]
md = Cs(CS_ARCH_X86, CS_MODE_64)
for b,e in funcs:
    ins = list(md.disasm(text[b-TEXT_RVA:e-TEXT_RVA], b))
    for i, x in enumerate(ins):
        o = x.op_str
        if ('+ 0x80]' in o or '+ 0x78]' in o) and 'rsp' not in o and 'rbp' not in o and 'rip' not in o and x.mnemonic in ('mov','lea'):
            nxt = ' ; '.join(f'{y.mnemonic} {y.op_str}' for y in ins[i+1:i+3])
            if 'call' in nxt or 'jmp' in nxt or 'mov' in nxt:
                print(hex(x.address), x.mnemonic, o, '||', nxt)
