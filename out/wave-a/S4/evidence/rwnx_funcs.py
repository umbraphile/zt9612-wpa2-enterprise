# rwnx_funcs.py — per-function summary: range from .pdata, direct calls, string leas.
# Read-only helper for S4. Usage: rwnx_funcs.py <sys> <rva[,rva...]> [<out.txt>]
import sys, re, struct, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_IMM, X86_REG_RIP


def main():
    path = sys.argv[1]
    want = [int(x, 0) for x in sys.argv[2].split(',')]
    data = open(path, 'rb').read()
    pe = pefile.PE(path, fast_load=True)
    IB = pe.OPTIONAL_HEADER.ImageBase
    secs = [(s.Name.rstrip(b'\0').decode(), s.VirtualAddress, s.Misc_VirtualSize,
             s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]

    def o2r(off):
        for n, va, vsz, raw, rsz in secs:
            if raw <= off < raw + rsz:
                return va + (off - raw)

    def r2o(rva):
        for n, va, vsz, raw, rsz in secs:
            if va <= rva < va + max(vsz, rsz):
                return raw + (rva - va)

    fo = r2o(pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].VirtualAddress)
    funcs = []
    for i in range(0, pe.OPTIONAL_HEADER.DATA_DIRECTORY[3].Size, 12):
        b, e, u = struct.unpack_from('<3I', data, fo + i)
        if b:
            funcs.append((b, e))
    funcs.sort()
    fb = [f[0] for f in funcs]

    def fof(rva):
        i = bisect.bisect_right(fb, rva) - 1
        if i >= 0 and funcs[i][0] <= rva < funcs[i][1]:
            return funcs[i]

    # strings by VA
    strs = {}
    for m in re.finditer(rb'[\x20-\x7e]{4,}', data):
        r = o2r(m.start())
        if r is not None:
            strs[IB + r] = m.group(0).decode('ascii')
    for m in re.finditer(rb'(?:[\x20-\x7e]\x00){4,}', data):
        r = o2r(m.start())
        if r is not None:
            strs[IB + r] = m.group(0).decode('utf-16le')

    # send wrapper func -> name map (from rwnx_send_ string leas)
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    tname, tva, tvsz, traw, trsz = [s for s in secs if s[0] == '.text'][0]
    code = data[traw:traw + trsz]
    insns = []  # (rva, mnem, size, [rip targets / imm], call target)
    for insn in md.disasm(code, IB + tva):
        rva = insn.address - IB
        c = None
        tg = []
        for op in insn.operands:
            if op.type == X86_OP_MEM and op.mem.base == X86_REG_RIP:
                tg.append(insn.address + insn.size + op.mem.disp - IB)
            elif op.type == X86_OP_IMM:
                if insn.mnemonic == 'call' and IB <= op.imm < IB + 0x219000:
                    c = op.imm - IB
                elif insn.size >= 9 and IB <= op.imm < IB + 0x219000:
                    tg.append(op.imm - IB)
        insns.append((rva, insn.mnemonic, tg, c))
    sendf = {}
    for rva, mn, tg, c in insns:
        for t in tg:
            if IB + t in strs:
                s = strs[IB + t]
                if s.startswith('rwnx_send_'):
                    f = fof(rva)
                    if f:
                        sendf.setdefault(f[0], s)

    outp = sys.argv[3] if len(sys.argv) > 3 else None
    lines = []

    def P(s=''):
        lines.append(s)
        print(s)

    for w in want:
        f = fof(w)
        if not f:
            P('RVA 0x%X: NOT in pdata' % w)
            continue
        P('=== func 0x%X..0x%X (%d bytes) %s' % (f[0], f[1], f[1] - f[0], sendf.get(f[0], '')))
        for rva, mn, tg, c in insns:
            if not (f[0] <= rva < f[1]):
                continue
            if c is not None:
                cs = strs.get(IB + c, '')
                P('  0x%X call -> 0x%X %s %s' % (rva, c, sendf.get(c, ''), ('[%s]' % cs) if cs else ''))
            for t in tg:
                if IB + t in strs:
                    P('  0x%X %s str 0x%X %r' % (rva, mn, t, strs[IB + t]))
    if outp:
        open(outp, 'w', encoding='utf-8').write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    main()
