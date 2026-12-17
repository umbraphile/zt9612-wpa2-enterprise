import json, struct
from capstone import *
from capstone.x86 import *
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
data = open(BIN, 'rb').read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
text_va, text_vs, text_raw = 0x1000, 0xd11d1, 0x400
code = data[text_raw:text_raw+text_vs]
hits = []
for ins in md.disasm(code, text_va):
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
            tgt = ins.address + ins.size + op.mem.disp
            if 0xfc000 <= tgt < 0xfe200:
                hits.append((ins.address, tgt, ins.mnemonic + ' ' + ins.op_str))
        elif op.type == X86_OP_IMM and 0x1400fc000 <= op.imm < 0x1400fe200:
            hits.append((ins.address, op.imm - 0x140000000, ins.mnemonic + ' ' + ins.op_str))
for a, t, s in hits:
    print(hex(a), '->', hex(t), '|', s)
print('total', len(hits))
open(OUT + '/xrefs_table_region.txt', 'w').write('\n'.join('%x -> %x | %s' % h for h in hits))
