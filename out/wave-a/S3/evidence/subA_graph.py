# Build direct-call graph for .text (capstone), cache to subA_calls.json
import json, bisect
from capstone import *
from capstone.x86 import *
BIN = r"C:/Users/osakadrift/wifi6-re/cabs/cab1/usbwifi_ndis650.sys"
OUT = r"C:/Users/osakadrift/wifi6-re/out/wave-a/S3/evidence"
data = open(BIN,'rb').read()
funcs = [l.split('\t') for l in open(OUT+"/functions.tsv").read().splitlines()[1:]]
F = [(int(a,16), int(b,16)) for a,b,c in funcs]
beg = [a for a,b in F]
def fn(rva):
    i = bisect.bisect_right(beg, rva)-1
    if i>=0 and F[i][0] <= rva < F[i][1]: return F[i]
    return None
md = Cs(CS_ARCH_X86, CS_MODE_64); md.detail=True
# text file offset 0x400 -> rva 0x1000, size to 0xd21d1
TEXT_END = 0x1000 + 0xd11d1
code = data[0x400:0x400+0xd11d1]
calls = {}   # caller_begin -> list of (instr_rva, target)
allc = []
for ins in md.disasm(code, 0x1000):
    if ins.mnemonic=='call' and ins.operands:
        op = ins.operands[0]
        if op.type==X86_OP_IMM:
            f = fn(ins.address)
            if f:
                calls.setdefault(f[0], []).append((ins.address, op.imm))
            allc.append((ins.address, op.imm))
json.dump({'calls':{('%x'%k):[('%x'%a,'%x'%t) for a,t in v] for k,v in calls.items()}}, open(OUT+"/subA_calls.json","w"))
print("callers-funcs:", len(calls), "total calls:", len(allc))
