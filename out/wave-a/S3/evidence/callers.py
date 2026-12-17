import sys, json
from capstone import *
from capstone.x86 import *
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
data = open(BIN, 'rb').read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
code = data[0x400:0x400+0xd11d1]
tgts = [int(x, 16) for x in sys.argv[1:]]
res = {t: [] for t in tgts}
for ins in md.disasm(code, 0x1000):
    if ins.mnemonic in ('call', 'jmp') and ins.operands:
        op = ins.operands[0]
        if op.type == X86_OP_IMM and op.imm in res:
            res[op.imm].append((ins.address, ins.mnemonic + ' ' + ins.op_str))
for t, v in res.items():
    print('== callers of %x: %d' % (t, len(v)))
    for a, s in v:
        print('   %x %s' % (a, s))
