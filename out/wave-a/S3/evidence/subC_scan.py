import sys, json, struct, bisect
from capstone import *
from capstone.x86 import *

BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
data = open(BIN, 'rb').read()
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail = True
code = data[0x400:0x400+0xd11d1]
BASE = 0x140000000

funcs = [l.split('\t') for l in open(OUT + "/functions.tsv").read().splitlines()[1:]]
F = [(int(a, 16), int(b, 16)) for a, b, c in funcs]
beg = [a for a, b in F]
def fn(rva):
    i = bisect.bisect_right(beg, rva) - 1
    if i >= 0 and F[i][0] <= rva < F[i][1]: return F[i]
    return None

mode = sys.argv[1]

insns = list(md.disasm(code, 0x1000))

if mode == 'callers':
    tgts = set(int(x, 16) for x in sys.argv[2:])
    res = {t: [] for t in tgts}
    for ins in insns:
        if ins.mnemonic in ('call', 'jmp') and ins.operands and ins.operands[0].type == X86_OP_IMM:
            imm = ins.operands[0].imm
            if imm in res: res[imm].append(ins.address)
    for t in sorted(res):
        print('== callers of %x: %d' % (t, len(res[t])))
        for a in res[t]:
            f = fn(a)
            print('   %x %s' % (a, ('func %x-%x' % f) if f else ''))

elif mode == 'ripref':
    # all refs (rip-relative mem, imm64, or raw qword in any section) to target RVAs
    tgts = set(int(x, 16) for x in sys.argv[2:])
    out = []
    for ins in insns:
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                t = ins.address + ins.size + op.mem.disp
                if t in tgts or any(abs(t - x) <= 0x40 for x in tgts):
                    out.append((ins.address, t, ins.mnemonic + ' ' + ins.op_str))
            elif op.type == X86_OP_IMM and (op.imm - BASE) in tgts:
                out.append((ins.address, op.imm - BASE, ins.mnemonic + ' ' + ins.op_str))
    for a, t, s in out:
        f = fn(a)
        print('INS %x -> %x | %s | %s' % (a, t, s, ('func %x-%x' % f) if f else ''))
    # raw qword / dword pointers anywhere in file
    for t in sorted(tgts):
        for width, fmt in ((8, '<Q'), (4, '<I')):
            pat = struct.pack(fmt, BASE + t) if width == 8 else struct.pack(fmt, t)
            i = 0
            hits = []
            while True:
                j = data.find(pat, i)
                if j < 0: break
                hits.append(j); i = j + 1
            if hits:
                print('PTR%d %x: %s' % (width * 8, t, ' '.join(hex(h) for h in hits[:40])))
